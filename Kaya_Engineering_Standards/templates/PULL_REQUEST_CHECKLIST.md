# Pull Request Checklist

## Summary

- [ ] The change has a clear, focused purpose.
- [ ] Existing patterns and relevant standards were reviewed.

## Correctness

- [ ] Expected and failure paths are handled.
- [ ] Existing behaviour is preserved unless intentionally changed.

## Security

- [ ] Input is validated.
- [ ] Authorisation is enforced server-side.
- [ ] Secrets and sensitive data are not logged or exposed.
- [ ] CSRF, XSS, SSRF, file and redirect risks were considered where relevant.
- [ ] New CodeQL and image findings were reviewed one by one, and none was dismissed without owner approval.
- [ ] New third-party files have a licence that allows distribution, and are listed in `THIRD_PARTY_NOTICES.md`.

## Data and compatibility

- [ ] Database changes include safe migration handling.
- [ ] Existing installations have an upgrade path.
- [ ] Destructive behaviour is explicit and recoverable where practical.

## Quality

- [ ] Relevant tests were added or updated.
- [ ] Tests were actually run and the command/result is recorded.
- [ ] Logging and auditing are appropriate.
- [ ] Performance impact was considered.
- [ ] No replaced files, copies, test output or logs were left behind.

## UI

- [ ] Light and dark mode checked.
- [ ] Responsive layout checked.
- [ ] Keyboard and accessibility checked.
- [ ] Empty, loading, stale and error states are clear.
- [ ] Authenticated browser acceptance began at the normal landing page and followed genuine user journeys through the intended menus and controls.
- [ ] Every displayed navigation link was verified to reach an implemented destination; direct URL checks were supplementary only.
- [ ] Relevant permission, enabled, disabled, unconfigured and error states and complete workflows were tested.
- [ ] The feature is discoverable and accessible through its intended user interface; otherwise acceptance fails.

## Documentation

- [ ] User and engineering documentation updated.
- [ ] Documentation impact has been assessed.
- [ ] Relevant repository guides were created or updated.
- [ ] Existing onboarding and empty states were reviewed.
- [ ] New or updated onboarding was added where applicable.
- [ ] In-application guide links resolve to stable canonical paths.
- [ ] If no documentation or onboarding change was required, the PR explains why.
- [ ] ADR added when required.
