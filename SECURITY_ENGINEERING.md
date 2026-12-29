# Kaya Security Engineering Standard

This document is mandatory for every change to Kaya. Kaya is a security-sensitive infrastructure-management product. A self-hosted or internal deployment is not assumed to be harmless, and secure operation must not depend on every installer being a security specialist.

If you are wanting to access Kaya from outside your network, then we would suggest you make use of a proxy.

## Scope and use

Before changing application code, an engineer or coding agent must:

1. Read this document.
2. Identify the trust boundaries and security-sensitive data affected.
3. Decide whether authentication, role-based authorisation, and object-level authorisation are required.
4. Review relevant input, output, browser, network, file, secret, audit, and deployment risks.
5. Add or update tests for the security properties affected.
6. Include a Security Impact section in the completion summary.

If a proposed design creates a high-risk trust boundary, exposes a service, weakens a control, or changes how secrets are protected, stop and explain the design and alternatives before implementation.

## The Kaya Security Commandments

### 1. Deny by default

Every route, API endpoint, WebSocket, file and action is private unless it has been intentionally declared public. Public endpoints must be documented, narrowly scoped and tested.

### 2. Authentication is not authorisation

Every protected operation must verify both identity and permission.

### 3. Authorise the specific object

Permission to use a module does not automatically grant permission to every record within it. Verify ownership, membership or an explicit object-level grant on every object read or mutation.

### 4. Enforce security server-side

Buttons, menus, disabled fields, client-side checks and hidden routes are not security controls.

### 5. Treat all input as hostile

Validate browser, API, file, integration, header, cookie, environment and WebSocket input for type, length, format, range, expected values, ownership and permission.

### 6. Return the minimum necessary data

Do not expose full models, internal fields or secrets merely because they are available. Response schemas must explicitly select allowed fields.

### 7. Never expose or log secrets

Passwords, tokens, session cookies, encryption keys, TOTP seeds, recovery values and credentials must be redacted. Audit that a secret changed, never the secret itself.

Application-managed credentials must use a dedicated schema and Kaya's reviewed encryption helpers. Store ciphertext and only the minimum non-sensitive metadata; never store plaintext alongside it. Deployment-managed credentials take precedence over application-managed values, and incomplete or invalid deployment configuration must fail closed rather than falling back to the database. Before committing generated asymmetric credentials, validate the complete key pair with the production library that will consume it.

Database backups include application-managed encrypted credentials. Restore procedures must separately protect and restore the original `ENCRYPTION_KEY`; a database backup without that key is intentionally insufficient to recover encrypted material. Never place the plaintext credential or `ENCRYPTION_KEY` in backup metadata, manifests, logs, diagnostics, URLs, process arguments or audit records.

### 8. Use safe primitives

Use parameterised database queries, reviewed cryptographic libraries, secure random generation and structured process execution. Never invent custom cryptography. Never construct a shell command from untrusted strings.

### 9. Protect every state-changing browser action from CSRF

Every browser-initiated POST, PUT, PATCH and DELETE requires a server-generated, server-validated CSRF token. SameSite cookies are defence in depth, not a replacement.

### 10. Assume object identifiers can be guessed

UUIDs and long random identifiers reduce guessing but do not replace authorisation.

### 11. Treat outbound network access as dangerous

Every user-influenced outbound request must be reviewed for SSRF, DNS rebinding, redirects, schemes, embedded credentials, ports, timeouts, response sizes and TLS verification. LAN access must be constrained to the feature's authorised purpose.

### 12. Treat file handling as dangerous

Never trust filenames, paths, extensions or browser-provided content types. Generate storage names, constrain paths, limit sizes, validate content where practical, prevent archive traversal, and authorise every download.

When a separate program reads an uploaded file, give it a minimal environment without
Kaya's keys, access only to the files that it needs, and limits on memory, time and the
number of copies. If the host cannot enforce the file limits, refuse the action, say why, and
offer a safe alternative. `app/core/ffmpeg_sandbox.py` is the example.

### 13. Use secure defaults

An inexperienced user following the default installation path must not accidentally deploy Kaya in an obviously unsafe state. Dangerous compatibility options must be explicit and clearly labelled.

### 14. Fail closed

When a permission check, identity check, configuration validation or security dependency fails, deny the operation safely.

### 15. Preserve auditability

Security-sensitive actions must produce useful, redacted and tamper-resistant audit records containing actor, action, target, outcome, trusted client IP and request/correlation ID where available.

### 16. Do not weaken a security control to fix functionality

Do not solve CSP, TLS, permission, validation or authentication errors by broadly disabling the control. Find the underlying cause.

### 17. Avoid broad refactors during security fixes

Use small, reviewable changes with regression tests. Keep unrelated cosmetic and architectural work out of security patches.

### 18. Security changes require tests

Every corrected vulnerability must have a test that would fail if the vulnerability returned. Tests use only clearly fake credentials and synthetic infrastructure data.

### 19. Protect backwards compatibility carefully

Compatibility matters, but it does not override a Critical or High risk. Provide a migration path and release note when a security correction changes behaviour. Never silently alter or delete user data.

### 20. Never claim complete security

Security reviews and release notes must state their scope, assumptions and limitations. Automated scans are evidence, not proof of security.

### 21. Make operational notifications durable

Security and infrastructure notifications are backend-owned operational records. A source-state transition and its notification outbox row must commit in the same database transaction where the workflow supports transactions. Browser state, active sessions, WebSockets and request-scoped background tasks must never be required for event creation or delivery.

Notification implementations must keep the source action independent from provider availability, create recipient-specific in-application history before attempting optional channels, store delivery work durably, retry bounded transient failures, quarantine exhausted work visibly, and preserve a redacted correlation ID across source transition, outbox, event and delivery attempt. Workers require retained tasks, heartbeats, exception isolation, restart supervision and safe backlog health. Diagnostic notifications must use the same durable pipeline as production events. Logs, diagnostics and history must never expose subscription endpoints, keys, secrets or sensitive payloads.

## Required engineering checks

For every feature or fix, determine and document as applicable:

- The public, authenticated, administrator, agent, gateway, integration and local-process trust boundaries involved.
- Authentication requirements for HTTP and WebSocket paths, including disabled-user and revoked-session behaviour.
- Permitted roles and object-level rules for reads, writes, downloads, bulk actions and indirect identifiers.
- Input limits and allow-list validation for form, JSON, query, path, header, cookie, WebSocket, import and upload data.
- Output encoding, safe HTML handling, explicit response fields and cache policy.
- CSRF, XSS, SQL injection, SSRF, command injection and path traversal exposure.
- Secret storage, transport, display, masking, logging, audit, export and backup behaviour.
- Rate limits and resource limits, using the trusted client identity where relevant.
- Safe errors: no stack traces, SQL errors, paths, secrets or raw credential-bearing upstream responses.
- Audit events for successful and failed security-sensitive actions.
- Docker, proxy, dependency, migration and backwards-compatibility impact.

### Generic table export

Treat every table export as a protected data read. A shared export may include only the current user's authorised query result and server-approved visible columns; client-selected model fields, hidden metadata, credentials and decrypted secrets are forbidden. Server-paginated or large tables must reuse the authorised query builder, remove pagination without removing filters/sort/object scope, validate format and columns against allowlists, apply a documented resource bound or streaming strategy, prevent spreadsheet formula injection, return `no-store` downloads, and audit administrative or security-sensitive exports without row contents. Secure Vault, authentication material and other separately protected secret stores require purpose-built export designs and must never inherit generic export automatically.

## Security Impact completion format

Every feature or bug-fix completion summary must include:

### Security Impact

- **Security-sensitive components touched:** List them, or state none.
- **Authentication and authorisation:** Describe requirements and object-level enforcement.
- **Input validation:** Describe limits and validation added or changed.
- **Secrets or personal data:** Describe what is involved and how it is protected.
- **Tests:** List security and regression tests added or updated.
- **Remaining risks or assumptions:** State them explicitly.

For a genuinely security-neutral change, state why it does not alter trust boundaries, permissions, untrusted input, sensitive output, secrets, audit behaviour or deployment security.

## Review and exceptions

Any exception to this standard requires an explicit, documented owner decision recording the affected commandment, threat model, compensating controls, expiry/review date and tests. Record accepted risks in
[the security follow-ups](docs/security/FOLLOW_UPS.md). A scanner suppression must be narrow and explain why the result is a false positive or accepted risk.
