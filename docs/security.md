# Security

## Authentication

Kaya uses email/password authentication with optional TOTP two-factor authentication.

Login flow:

1. If no users exist, `/login` redirects to `/setup`.
2. `/setup` creates the initial admin user.
3. `/login` validates CSRF, rate limits attempts, verifies the password hash, and checks whether TOTP is enabled.
4. If TOTP is enabled, a pending 2FA session state is set before final login.
5. On successful login, `user_id` and a generated `session_id` are stored in the signed session cookie.
6. An `AppSession` row is created for audit/activity tracking.

## Roles

- Admin: full administrative access, settings, users, audit logs, sensitive remote recordings
- Editor: can create and modify operational records
- Viewer: read-only access to most authenticated pages

Authorisation is implemented with FastAPI dependencies:

- `require_user`
- `require_editor`
- `require_admin`

## Sessions

Session handling uses Starlette `SessionMiddleware`, so session data is stored client-side in a signed cookie. Authenticated requests require a matching active `AppSession` row for an enabled user. Revoked, expired or missing sessions are denied.

Session cookies use `same_site=strict`. The secure flag can be configured and is reinforced for HTTPS requests.

## Passwords And Secrets

- Passwords are hashed with Argon2.
- Initial setup and user creation require passwords of at least 12 characters.
- Password reset tokens are stored as SHA-256 hashes.
- Password reset links expire after one hour.
- Login and password reset flows have in-memory rate limiting.
- TOTP secrets are Fernet-encrypted.
- Stored secrets such as licence keys, SMTP passwords, DNS provider secrets, backup passwords, and API tokens are Fernet-encrypted.

## CSRF

Browser form flows include CSRF tokens. Several JSON/form endpoints explicitly validate CSRF. Bearer-token agent APIs do not use CSRF because they are non-browser API clients; their safety depends on token secrecy.

## Secure Send

Secure Send uses per-package AES-256-GCM content keys, Argon2 credential verification and opaque recipient sessions. Recipient access requires the high-entropy URL token, a sender-selected PIN and a generated passphrase. The gateway fail-closes unknown routes and hosts with an unbranded `403`, restricts methods, origins, body sizes and static assets, protects its health endpoint, suppresses bearer-path access logs, and applies a restrictive content security policy, HSTS over HTTPS, no-store responses, throttling and session-bound CSRF protection. Expiry, revocation, deletion and one-download completion revoke access; a background cleanup worker destroys expired file and note ciphertext. See [Secure Send](https://docs.kaya-app.uk/docs/user-guide/secure-send) for deployment, reverse-proxy logging and recovery details.

## Security Headers

Security headers are applied by middleware and include content security policy, frame controls, referrer policy, permissions policy, content type protection, cache control, and optional HSTS.

Trusted host behaviour is configurable through site settings and environment settings.

## Retired hosted evaluation environment

The shared public evaluation deployment and its cross-cutting application mode were permanently removed for v0.27. Kaya now exposes only the ordinary production paths, protected by their normal authentication, module permissions, role and object authorisation, CSRF validation, input validation, and audit controls. Operators should evaluate Kaya in an isolated environment they control, using synthetic data.


## Current Risks

- Rate limits are in-memory and not distributed.
- RBAC is coarse-grained.
- Permissions are manually applied per route.
- Hardware photos are validated more strongly than general attachments.
- No antivirus/content scanning.
- Remote recordings may contain sensitive data.
- Licence exports can expose decrypted product keys.
- Losing `ENCRYPTION_KEY` breaks decryption of stored secrets.
- Agents receive decrypted backup credentials and backup keys when jobs are dispatched.
- Background jobs run in the web process.
- Multi-replica deployments could duplicate polling and job processing.
- Security Centre's public vulnerability sources other than Debian's package
  indexes aren't signed by their publishers and rely on verified HTTPS. Debian's
  indexes are checked against Debian's archive keys. See
  [Vulnerability Intelligence](modules/vulnerability-intelligence.md#security).

## Runtime maintenance residual risks

On 27 December 2026 the Kaya build used Python 3.12.16 and Node 24.24.0.
Trivy reported no fixable HIGH or CRITICAL findings for the local Kaya and
updated Agent builds. Unfixed findings remain open. These scans cover image
contents only. Recheck the exact release images before approval.

Kaya's maintainers, not its users, keep bundled dependencies current. Dependabot
proposes weekly updates for Python, npm, Docker, Compose and GitHub Actions, and
the security workflow below reports advisories. About Kaya shows users the
advisories, but does not ask them to update a dependency. When adding or closing
an entry in [FOLLOW_UPS.md](security/FOLLOW_UPS.md), update `MITIGATIONS` and
`EOL_IMAGES` in `app/services/maintenance.py`.

Security checks retain the full Python and npm audits (including development
dependencies), Trivy JSON and CycloneDX SBOMs. The image jobs fail for fixable
HIGH or CRITICAL findings or an unsupported base OS. CI builds the Agent at
Kaya's recorded submodule revision. A separate Agent change only reaches CI
after that revision is updated.

Tailwind CLI 4.1.18 removes development dependency `tar` 7.5.24. The previous
lockfile matched 22 npm advisories (CVE-2026-140118–140119, 140229–140231,
140234–140241 and 140244–140252). The full npm audit now reports none.

The Agent build at `62a2352` shipped pip 25.0.1 with six Trivy findings
(CVE-2025-8869, CVE-2026-13346, CVE-2026-3219, CVE-2026-6357,
CVE-2026-8643 and CVE-2026-1703). The separately tested Agent update
uses pip 26.3.1 during the build and removes it after checking dependencies.
Kaya now pins the updated Agent at `ca1f190`.

### Kaya application image

The unique CRITICAL findings currently reported by Trivy are:

| CVE | Component | Remediation status | Practical exposure and mitigation | Review trigger |
|---|---|---|---|---|
| CVE-2023-45853 | zlib1g | No fixed version reported by current Debian metadata | Relevant to crafted compressed input. Kaya does not expose a general decompression endpoint; keep package current and constrain upload/media processing. | Debian fix or Trivy vendor-status change |
| CVE-2023-6879 | libaom3 | No fixed version reported | Relevant to crafted AV1/media input through ffmpeg. Media conversion is bounded and authenticated; update Debian multimedia packages when fixed. | Debian/ffmpeg security update |
| CVE-2025-47917 | libmbedcrypto7 | No fixed version reported | Transitive multimedia/crypto exposure, not a Kaya protocol endpoint. Keep image refreshed and avoid untrusted media sources. | Debian fix or affected feature change |
| CVE-2025-7458 | libsqlite3-0 | No fixed version reported | Local database parsing only; no attacker-controlled database file is accepted by normal deployment. Keep database files owner-controlled. | Debian SQLite fix |
| CVE-2026-135736 | ffmpeg libraries | No fixed version reported | Media parsing risk if an authenticated user submits crafted media. Preserve authentication, size limits and isolated conversion. | Debian/ffmpeg fix |
| CVE-2026-34873 / CVE-2026-34875 | libmbedcrypto7 | No fixed version reported | Same transitive crypto exposure as above; no direct network listener. | Debian fix |
| CVE-2026-115490 / CVE-2026-116375 | libmbedcrypto7 | No fixed version reported | TLS handshake findings in the transitive media stack. Review upstream applicability and refresh the image when patched. | Debian fix |
| CVE-2026-58016 | libglib2.0-0 | No fixed version reported | Transitive multimedia dependency; exposure depends on crafted media processing. | Debian/ffmpeg fix |
| CVE-2026-60002 | openssh-client | No fixed version reported | Client-only package used for outbound Remote Manager connections; not an SSH server. Restrict destination, credentials and host-key policy. | Debian OpenSSH fix |
| CVE-2026-6653 | libxml2 | No fixed version reported | XML parsing is limited to supported application/integration inputs; retain size and format validation. | Debian libxml2 fix |

### Official PostgreSQL image

The official `postgres:16.16` image remains required. Trivy reports these
unique CRITICAL findings:

| CVE | Component | Remediation status | Practical exposure and mitigation | Review trigger |
|---|---|---|---|---|
| CVE-2025-68121 | gosu Go stdlib `v1.24.6` | Fixed in newer Go releases, but not yet in the official gosu binary | gosu is a startup privilege-drop helper inside the PostgreSQL container, not a Kaya network endpoint. Retain official image, restrict container access and update when Docker Library publishes a rebuilt gosu. | New official PostgreSQL image or gosu release |
| CVE-2026-6653 | PostgreSQL image libxml2 | No fixed version reported by current image metadata | PostgreSQL container dependency; exposure is through database-side library use, not Kaya HTTP. Keep the official image current and monitor Debian updates. | Official PostgreSQL image refresh |

The refreshed official image (manifest digest
`sha256:8c56a5f8982cf54400049fdfa1887ac6c3894f9a3c2e1c96646a69a7b9751084`)
had 30 fixable HIGH or CRITICAL findings, all in the Go standard library
bundled with `gosu` 1.20. Recheck the official image on refresh and retain
the full results.

### Official Guacamole image

`guacamole/guacd:1.6.0` contains Alpine 3.18.12, which is past
[end of support](https://alpinelinux.org/releases/). Zero reported HIGH or
CRITICAL findings on this base cannot establish patch coverage. Keep guacd
internal and retest RDP and VNC when a supported stable image is available.

### Python dependencies

`pip-audit` reports one open advisory. It is not suppressed, so the Security
checks workflow fails until a fixed release is installed.

| CVE | Component | Remediation status | Practical exposure and mitigation | Review trigger |
|---|---|---|---|---|
| CVE-2026-137940 (GHSA-rr9w-vmjp-9cg9) | Pillow 13.0.0, installed through `qrcode[pil]` | Open. Fixed upstream (Pillow pull request 10641) but not yet released: no Pillow release after 13.0.0 existed on 27 December 2026 | The flaw is in `ImageMath` integer division and modulo, which can crash on a crafted 32-bit integer TIFF. Kaya never calls `ImageMath`. Pillow is used only to draw TOTP QR codes and to read hardware asset photos. Photos must be PNG, JPEG, GIF or WebP with matching file signatures, and each photo is decoded only by its own format's decoder, so a TIFF is never parsed. This restriction reduces exposure; it does not fix the flaw. | A Pillow release containing the fix: pin it directly in `requirements.txt` |

### Dependency locking improvement

The Python requirements file remains version-pinned but does not use pip hash
locking. Hash-locked Python requirements are a separate future security
improvement and are intentionally outside this maintenance change.

### Production release checklist

Before production release, obtain owner acceptance for the residual container
findings above and complete:

1. Two-node HA replication, synchronisation, failover and recovery validation
   using disposable or approved non-production nodes.
2. End-to-end Remote Manager SSH validation against a disposable SSH target.
3. End-to-end Guacamole browser-session validation through the supported proxy
   path, including authentication, connection and teardown.
4. Re-run the Kaya, Agent, guacd and PostgreSQL Trivy scans, `pip-audit`, `npm audit`, the
   full test suite, and `git diff --check` from the release candidate.
5. Confirm no production database, live HA node, release tag or production
   image is changed until the separate release approval is recorded.
