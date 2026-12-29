# Release audit: dev to main

Reviewed 29 December 2026. The candidate is `dev` at commit `cf2d43f` plus the
uncommitted housekeeping changes described here. The last public release is v0.40.1.

**Recommendation: do not merge yet.** The code passed every automated check except
the known Python and container findings below. The [open items](#open-items) need
owner decisions or tests on real systems first.

## Cleanup

Every file reviewed individually is listed in the
[cleanup inventory](release-audit-cleanup.csv), with its size, purpose and reason.

| Group | Files | Size |
| --- | --- | --- |
| Removed: output from old test runs | 95 | 552,942 bytes |
| Removed: unused screenshots, scripts, images and fonts | 36 | 3,240,025 bytes |
| Waiting for an owner decision | 3 | See below |

Nothing in Kaya, its tests, its workflows or its deployment files uses the removed
files. Git history still contains them, so cloning the repository does not get smaller.

- The 27 screenshots in `review-switch/` were copied to the owner's design archive
  outside the repository. Every copy matched its committed original by checksum.
- `ha_failover.js` was replaced by `ha_live.js`, and `docker-compose.phase8-ci.yml` by
  `docker-compose.phase8-production-ci.yml`.
- Two Remote Manager screenshots, `Logo.jpg` and four IBM Plex font weights were not
  used by any page or stylesheet.

No test, fixture, migration, guide or upgrade path was removed.

### Files that need a decision

**`performance_1.py` and `performance_capture_controls_1.js`** are the finished version
of performance capture. That version was live on 17 October 2026. Commit `e29455a` on
21 October put the first version back and saved the finished one under these names. It
also removed the discard endpoint and button. The newer tests were deleted on
29 October in `4eb7f32`. Kaya therefore currently lacks:

- up to four finished captures kept for 15 minutes, and a way to discard them
- clearer capture status and safer error details
- status checks every two seconds instead of every second

Suggestion: restore the finished version with its endpoint, button and tests, then
delete the `_1` files.

**`remote_manager_settings.html`** is not shown by any page, but
`tests/test_module_tabs.py` reads it to check its tab styling. Suggestion: remove the
file and that one line of the test together.

### Kept

- Two pairs of tests have identical content, in `tests/test_network_traffic.py` and
  `tests/test_phase10_platform.py`. All were kept.
- `IBMPlexSans-Regular.woff2` is not used by a stylesheet, but a Secure Send test names
  it as a file that must be refused.
- `httpx2` looks like a duplicate of `httpx`, but Starlette's test client uses it and
  a test checks its version.
- `external/Kaya-Docker-Agent` is the only submodule and is intentional.

### Ignore rules and documentation

- `data/`, `uploads/` and `tmp/` are now ignored only at the top of the repository.
  The old rules would also have hidden source folders with those names.
- Local environment files, databases and validation output are now ignored, and
  the Docker build leaves out logs, dumps, databases and Python caches.
- The release notes now introduce Security Centre as a new module. A draft had told
  every user to revalidate it after upgrading, but v0.40.1 does not contain it.
- The architecture, security, deployment and README pages had small errors, now fixed.

## Test results

All tests ran on the candidate files, using made-up data.

| Check | Result |
| --- | --- |
| Full test suite with PostgreSQL 16.16 | 3,159 passed, 0 failed, 11 skipped |
| Full test suite without PostgreSQL, as CI runs it | 2,549 passed, 0 failed, 353 skipped. 343 of those need PostgreSQL |
| Three tests that need special set-ups | Passed separately. The other 8 skips are the half of a test pair meant for the other database |
| Release runtime check (install, SQLite upgrade, restart, outage, backup and restore) | Passed |
| SQLite upgrade and recovery check | All 45 scenarios passed |
| Ruff, compile check, shell syntax, whitespace | Passed |
| Stylesheet rebuild | Identical to the committed file |
| Database migrations | One head, `20261223_01` |
| Compose files and release bundle check | Passed |
| Upgrade from v0.40.1 | All 133 application tables unchanged, backup restored identically, and v0.40.1 started again on its restored database |
| npm audit | No findings |
| Python audit | One finding: Pillow CVE-2026-137940 |
| Secret scan of 1,103 commits | 39 matches. All were test values, test vectors or ordinary code |

Merging `dev` at `cf2d43f` into `main` produces exactly the files on `dev`, so these
results also cover the merged code. Repeat them if either branch changes.

GitHub's CI, database, Docker and release-readiness workflows passed on `cf2d43f`. The
security workflow failed on the known findings below.

## Security findings

| Finding | Status |
| --- | --- |
| Pillow CVE-2026-137940 | Decided: wait for 13.1.0, due 2 January 2027 |
| Kaya image | 20 critical records, 12 different CVEs, no fixes available. All are in the [security guide](security.md#kaya-application-image) |
| PostgreSQL image | Two critical CVEs. 30 fixable high or critical findings, all in `gosu`. Waiting for a new official image |
| guacd image | Built on an unsupported Alpine version, so a clean scan proves nothing. Risk accepted for now |
| CodeQL | 27 open alerts, 8 of them high. All were checked and none is exploitable |

Details and decisions are in the [security follow-ups](security/FOLLOW_UPS.md).

## Open items

Before merging to `main`:

1. **Pillow.** Install 13.1.0 when it is released, or accept the finding for this
   release.
2. **Debian security data.** No licence was found. Ask Debian, or accept the risk.
3. **CodeQL.** Accept the review of the 27 alerts.
4. **Container findings.** The [release checklist](security.md#production-release-checklist)
   requires the owner to accept them.

Before a public release:

5. **Tests on real systems.** The same checklist requires a two-node High Availability
   test, and full SSH and browser remote desktop sessions. No evidence of these was
   found for this candidate.
6. **Version.** Choose it, then rename and complete the release notes.
7. **Release candidate.** Publish an `-rc.1` build and test it with the install and
   upgrade scripts.

Not blocking:

- `guacamole-common.min.js` has no licence text beside it. This was already the case in
  v0.40.1. Its Apache 2.0 licence requires a copy.
- Kaya cannot yet collect security evidence for a release by itself (**NOT MET /
  DEFERRED**).
- 26 test files have PostgreSQL tests that CI does not run. They passed here.

Merge the code and documentation together. The README tells users to download
`upgrade-kaya.sh` from `main`, which has the old version until then.

## Security impact

- **Components:** no application code changed. The changes cover ignore rules, Docker
  build exclusions, documentation and removed test output.
- **Sign-in, permissions and input checks:** unchanged.
- **Secrets and personal data:** none found in the repository or its history by the scan.
- **Tests:** none were removed, skipped or weakened.
- **Remaining risk:** the open items above.
