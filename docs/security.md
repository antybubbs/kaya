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

Session cookies use `same_site=lax`. The separate Secure Send gateway uses `strict`. The secure flag can be configured and is reinforced for HTTPS requests.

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

## Network Scan

Network Scan sends traffic to private networks that an administrator chooses. It is off for every VLAN by default.

- **Who:** administrators with VLAN/IP Manager access start, cancel and schedule scans, and delete results. Editors can
  dismiss results. Viewers can only read them.
- **Where:** private IPv4 subnets of an authorised VLAN. Never a network that Kaya's own containers use.
- **How much:** 1,024 addresses in one scan, one scan at a time, pings and TCP ports 22, 80, 443 and 445 only.
- **Writes:** the scan's database connection can write only to the three Network Scan tables.
- **Audit:** starting, cancelling, scheduling, dismissing, restoring and deleting are recorded.

The reasons are in [ADR-0007](../Kaya_Engineering_Standards/adr/ADR-0007-native-network-scan.md).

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

On 30 December 2026 the Kaya build used Debian 13, Python 3.12.16 and Node
24.24.0. Trivy reported no fixable HIGH or CRITICAL findings for the Kaya and
Agent images built by CI. Unfixed findings remain open and are listed below. These scans cover
image contents only. Recheck the exact release images before approval.

| Image | Base | Critical CVEs | High CVEs |
|---|---|---|---|
| Kaya | Debian 13 (was Debian 12) | 4 (was 12) | 48 (was 114) |
| Kaya Docker Agent | Debian 13 | 0 | 17 |
| `postgres:16.16` | Debian 13 | 2 | 56 |
| `guacamole/guacd:1.6.0` | Alpine 3.18, out of support | Unknown | Unknown |

Kaya, Flow Collector and Secure Send use the same Kaya image.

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

Debian lists no fix for any of these. Moving from Debian 12 to Debian 13 removed eight
critical CVEs. The remaining critical CVEs are:

| CVE | Package | Why it is installed | Can Kaya reach it? | Review when |
|---|---|---|---|---|
| CVE-2026-115490, CVE-2026-116375 | `libmbedcrypto16` 3.6.6 | FFmpeg's SRT and RIST streaming support needs it | No. Both are in TLS 1.3 connections. Kaya limits FFmpeg to local files | Debian fixes mbedTLS |
| CVE-2026-60002 | `openssh-client` 10.0p1 | Kaya runs `ssh-keyscan` to read a host's SSH key | No. The flaw is in the `ssh` program, when a server renews its keys during a session. Kaya never runs `ssh`: sessions use the Node.js `ssh2` library | Debian fixes OpenSSH |
| CVE-2026-6653 | `libxml2` 2.9.14 | FFmpeg's Blu-ray, DASH and SVG support needs it | No. Kaya limits FFmpeg to WebM video and has no other XML parser | Debian fixes libxml2 |

FFmpeg converts RDP and VNC recordings to MP4. It brings in three of the four critical
CVEs and 22 of the 48 high ones. The owner has decided to keep MP4 export. Kaya reads
recordings only as WebM with VP8 or VP9 video, and only administrators can export them.
FFmpeg's own code still reads that video, so a new flaw in its WebM, VP8 or VP9 support
would affect Kaya. To limit the damage, FFmpeg runs without Kaya's keys and with limits on
files, memory and time. If the host cannot enforce the file limits, MP4 export is off. See
[FFmpeg isolation](security/FOLLOW_UPS.md#ffmpeg-isolation).

The high findings, by package:

| Packages | CVEs | Can Kaya reach them? |
|---|---|---|
| `libexpat1`, `libxml2` | 11 | No. Kaya parses no XML |
| `libsqlite3-0` | 7 | No. They need full-text search, changesets or the `.recover` command, which Kaya does not use |
| `openssh-client` | 5 | No. They concern the SSH server, Kerberos sign-in or the `ssh` command line |
| `libcjson1`, `libsndfile1`, `libtiff6` | 7 | No. They are FFmpeg libraries for other formats. Kaya's photo library, Pillow, has its own copies |
| `libx11-6`, `libxi6`, `libxrender1` | 4 | No. They need a graphical desktop connection |
| `libgssapi-krb5-2` and related | 3 | No. Kaya does not use Kerberos |
| `util-linux`, `libacl1`, `dpkg`, `perl-base`, `gpgv`, `ncurses`, `systemd` libraries | 10 | No. They need commands that Kaya does not run, or local access to the container. `gpgv` is used, but the flaw is in a separate TPM program that is not installed |
| `libc6` | 1 | Not known to be. The flaw is in glibc's character conversion. Python uses its own |

"No" describes Kaya's code on 29 December 2026. It does not fix the flaw. The
container's root file system is read-only, processes cannot gain privileges, and Kaya
runs as an unprivileged user.

### Kaya Docker Agent image

There are no critical CVEs. The 17 high ones are in Debian base packages that the Kaya
image also has: `util-linux`, `libsqlite3-0`, `dpkg`, `libacl1`, `libc6`, `ncurses`,
`systemd` libraries and `perl-base`. Debian lists no fixes.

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
internal, connect only to trusted hosts, and retest RDP and VNC when a supported official image
is available. The owner decided to keep the official image. Its
[isolation and remaining risk](security/FOLLOW_UPS.md#guacd-160-on-alpine-318) are recorded in
the follow-ups.

### Python dependencies

`pip-audit` reports one open advisory. It is not suppressed, so the Security
checks workflow fails until a fixed release is installed.

| CVE | Component | Remediation status | Practical exposure and mitigation | Review trigger |
|---|---|---|---|---|
| CVE-2026-137940 (GHSA-rr9w-vmjp-9cg9) | Pillow 13.0.0, installed through `qrcode[pil]` | Open. Fixed upstream (Pillow pull request 10641) but not yet released: no Pillow release after 13.0.0 existed on 31 December 2026. The owner deferred the fix to Kaya v0.41.1, due in early January 2027 | The flaw is in `ImageMath` integer division and modulo, which can crash on a crafted 32-bit integer TIFF. Kaya never calls `ImageMath`. Pillow is used only to draw TOTP QR codes and to read hardware asset photos. Photos must be PNG, JPEG, GIF or WebP with matching file signatures, and each photo is decoded only by its own format's decoder, so a TIFF is never parsed. This restriction reduces exposure; it does not fix the flaw. | A Pillow release containing the fix: pin it directly in `requirements.txt` |

### Dependency locking improvement

The Python requirements file remains version-pinned but does not use pip hash
locking. Hash-locked Python requirements are a separate future security
improvement and are intentionally outside this maintenance change.

### Production release checklist

Before production release, obtain owner acceptance for each residual finding above and
in the [security follow-ups](security/FOLLOW_UPS.md). Then complete the steps below. The
[release acceptance plan](release-acceptance.md) has instructions and expected results:

1. Two-node HA replication, synchronisation, failover and recovery validation
   using disposable or approved non-production nodes.
2. End-to-end Remote Manager SSH validation against a disposable SSH target.
3. End-to-end Guacamole browser-session validation through the supported proxy
   path, including authentication, connection and teardown.
4. Re-run the Kaya, Agent, guacd and PostgreSQL Trivy scans, `pip-audit`, `npm audit`, the
   full test suite, and `git diff --check` from the release candidate.
5. Confirm no production database, live HA node, release tag or production
   image is changed until the separate release approval is recorded.
