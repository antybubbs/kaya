# Kaya agent instructions

These instructions apply to the entire repository.

## Mandatory security standard

Before changing application code, read and follow [SECURITY_ENGINEERING.md](SECURITY_ENGINEERING.md). Do not proceed on assumptions based only on function or middleware names; trace the actual HTTP, API, WebSocket, agent, file or background-job path.

For every code change:

1. Identify affected trust boundaries.
2. Identify whether authentication is required.
3. Identify the roles permitted to perform the action.
4. Check object-level authorisation for every referenced record or file.
5. Validate all new input by type, length, format, range, expected value, ownership and permission.
6. Confirm output encoding and data minimisation.
7. Consider CSRF, XSS, SQL injection, SSRF, command injection and path traversal as applicable.
8. Confirm secrets are not logged, audited, returned or placed in URLs or process arguments.
9. Add or update relevant tests, using clearly fake data only.
10. Preserve redacted audit logging for security-relevant actions.
11. Avoid weakening existing controls or making broad security refactors.
12. Report security concerns discovered during unrelated work.
13. Stop and explain before introducing a high-risk design or materially expanding a trust boundary.

Every feature or bug-fix completion summary must contain the **Security Impact** section defined in `SECURITY_ENGINEERING.md`, including security-sensitive components, authentication and authorisation, input validation, secrets or personal data, tests, and remaining risks or assumptions. For a security-neutral change, explain why it is neutral.

## Change discipline

- Preserve Kaya's module structure, visual branding and working behaviour unless a documented security requirement demands a change.
- Keep Kaya simple to install, use, upgrade and maintain. Reuse what exists, and do not add
  options, services or abstractions for hypothetical needs. See section 5.2 of the
  [engineering standards](Kaya_Engineering_Standards/KAYA_ENGINEERING_STANDARDS.md).
- Prefer small, reviewable patches and focused regression tests.
- Do not reset databases, destructively migrate data, rotate/delete credentials, alter accounts, or test destructively against live services without explicit owner approval.
- Never put discovered secret values in terminal output, reports, fixtures or commits.
- Follow existing repository conventions where they remain safe.

## User guidance and documentation

Before changing a user-facing module, inspect its current empty, loading,
stale, error and permission states and the relevant `docs/guides/` or module
guide. Assess documentation impact for every task. Update the canonical guide,
contextual onboarding and in-application links in the same change when
behaviour or setup changes. Reuse the shared guided empty-state component and
Kaya UI tokens; do not create module-specific onboarding systems. Validate
guide links and explain in the completion report when no documentation change
was necessary.

For user-facing UI changes, also follow the authoritative authenticated-browser
visual acceptance requirements in
`Kaya_Engineering_Standards/standards/UI_DESIGN_STANDARD.md`: inspect rendered
screenshots across applicable themes, viewports, shared-component consumers and
configuration states; compile central CSS and verify reproducibility; and
explicitly report any validation that could not be completed.
