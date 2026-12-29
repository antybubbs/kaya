# Release readiness: dev to main

Reviewed 29 December 2026. The candidate is `dev` at `cf2d43f` plus the local commits
listed under [Changes](#changes). None is pushed. The last public release is v0.40.1.

**Recommendation: CONDITIONAL PASS** for pushing `dev` and publishing `v0.41.0-rc.1`.
v0.41.0 itself is not ready until every condition below is met.

| Condition | Who |
| --- | --- |
| 1. Decide each [remaining risk](security/FOLLOW_UPS.md#risks-waiting-for-the-owner) separately | Owner |
| 2. Pass the [acceptance checklist](release-acceptance.md#owner-checklist) on real systems, including two-node High Availability and Windows RDP | Owner |
| 3. Ask Debian about its data, or record a decision | Owner |
| 4. Install Pillow 13.1.0 once a check confirms the fix, or accept the risk | Maintainer, owner |
| 5. Push, then confirm the GitHub workflows and alert numbers | Owner approves, maintainer |
| 6. Confirm that Kaya may distribute the brand images in `app/static/brand/` | Owner |

GitHub's security workflow will stay red after a push. It fails for Pillow, for `gosu` in
the PostgreSQL image and for guacd's unsupported base. Read its report for anything else.

## Security before and after

| | Before | After |
| --- | --- | --- |
| CodeQL, the 27 alerts on GitHub | 27 open, 8 high | 20 open, 2 high |
| CodeQL, JavaScript and workflows | Not scanned | 4 alerts, all high. False positives, but one led to a real flaw |
| Kaya image, critical CVEs | 12 | 4, none with a fix |
| Kaya image, high CVEs | 114 | 47, none with a fix |
| Docker Agent image | 0 critical, 16 high | The same, none with a fix |
| PostgreSQL image | 2 critical, 55 high | The same. The 30 fixable findings are in `gosu` |
| guacd image | Unknown: unsupported base | The same. See the [proposal](security/FOLLOW_UPS.md#proposal-not-implemented) |
| Python packages | 1: Pillow | The same |
| npm packages | 0 | 0 |

Image details are in the [security guide](security.md#kaya-application-image).

### Flaws fixed

| Flaw | Impact | Fix |
| --- | --- | --- |
| Runbook text could add HTML attributes to a page. Since v0.19.0 | Needs an account that can edit runbooks. In a test page the script ran. With Kaya's browser policy it was blocked, but styling and other attributes were not | Both the server and the live preview changed. 20,000 random texts tested |
| A disguised RDP or VNC recording could pull another media file into the MP4 export | Needs access to Remote Manager, and an administrator to export it. Local media files only | Kaya checks uploads for WebM, and limits FFmpeg to local WebM, VP8 and VP9 |
| Flagging a DNS query from a client's page returned an error after saving | A fault, not a security flaw. Also in v0.40.1 | Fixed, with a test |

The runbook flaw was in no CodeQL alert. It was found while checking whether the
JavaScript alert was really false. Every other place where Kaya's scripts build HTML was
then checked, and all of them escape their values.

### CodeQL alerts

Tests are in `tests/test_security_alert_regressions.py` unless another file is named.

**Resolved.** The scanner no longer reports these.

| Alert | Severity | Where and cause | Exploitable? | Change |
| --- | --- | --- | --- | --- |
| 12, 13, 14, 17 | High | `admin.py`: an administrator's backup folder becomes a path | No. Links were resolved and anything outside `/mnt/backups` was refused | The same check in a form that CodeQL recognises. Tested with `..` and links |
| 78, 79 | High | Tests looked for a host name inside an address | No, test code | The tests compare the exact host |
| 27 | Medium | `dns_manager.py`: an exception's text was returned | No. The text was one fixed sentence | A constant message |

**Remaining, from the original 27.**

| Alert | Severity | Where and cause | Reachable? | Why it is not exploitable |
| --- | --- | --- | --- | --- |
| 68, 69 | High | `stage2b_seed_dhcp_continuity.py` prints a test summary | No. A developer script, not run by Kaya | It refuses to run without the marker of a disposable database, and prints made-up data. No test |
| 74 | Medium | `kaya_ha_failover_helper.py` listens on `0.0.0.0:68` | Yes, on High Availability nodes | DHCP replies need this address. The socket is tied to one checked interface and closes after the probe |
| 2 | Medium | `admin.py`: redirect with a module and list name | Yes, administrators | Both must be in Kaya's own lists |
| 3, 4 | Medium | `rack_manager.py`: redirect with a side | Yes, editors | The side must be an allowed value |
| 26 | Medium | `rack_manager.py`: redirect with a rack number | Yes, editors | A whole number |
| 6 | Medium | `runbooks.py`: redirect with a page name | Yes, editors | Page names contain only letters, numbers and hyphens |
| 24 | Medium | `dns_manager.py`: redirect with a tab name | Yes, signed-in users | The tab must be in Kaya's list |
| 31 | Medium | `dns_manager.py`: redirect to the page the user came from | Yes, signed-in users | No scheme or host is allowed, and it must start with `/networking/dns-manager/clients/` |
| 25, 60, 66, 73 | Medium | `hardware_assets.py`: redirect with an asset number | Yes, editors or administrators | A whole number |
| 34 | Medium | `security_gateway.py`: redirect with a Secure Send token | Yes, anyone with the address | The token must match a fixed pattern without slashes. Tested in `test_secure_send.py` |
| 39, 40, 41 | Medium | `network_monitor.py`: redirect with a wallboard token | Yes, anyone with the address | The token is encoded, so it cannot add a host or a path |
| 76, 77 | Medium | `security_centre.py`: redirect with a message | Yes, administrators | The address is fixed and the message is encoded |

Every redirect starts with a fixed Kaya path. The tests send hostile addresses such as
`//attacker`, `/\attacker` and `javascript:`.

**Newly visible after a push.**

| Rule | Severity | Where and cause | Why it is not exploitable |
| --- | --- | --- | --- |
| `js/xss` | High | `runbooks.js` 463: pasted HTML is parsed | The parser runs nothing. Only text is taken from it and put in a text box. The live preview that shows the text had the flaw described above, now fixed |
| `actions/cache-poisoning` (3) | High | `rc-release-readiness.yml` 85, 123 and 199: runs a chosen commit | Only people with write access can start it, the commit must already be on `dev`, and the workflow uses no cache |

## Licensing

| Item | Status |
| --- | --- |
| Kaya | MIT, unchanged |
| Guacamole, xterm.js and the CaskaydiaCove font | Licences were missing. Added |
| ECharts | `NOTICE` was missing. Added |
| Other scripts, fonts and icons | Checked and listed in [Third-party notices](../THIRD_PARTY_NOTICES.md). The exact version of the Inter font could not be confirmed |
| Python, npm and Debian packages in the image | Their licence files are in the image. All allow distribution with an MIT application |
| Debian security data | **Open.** No licence found. Not in the image. A [question to Debian](security/FOLLOW_UPS.md#debian-security-data-licence) is drafted |
| Brand images | **Open.** The owner must confirm the rights |

A test now fails if a bundled component has no licence or notice.

## Test results

All data was made up. No live system was used.

**Automated**

| Check | Result |
| --- | --- |
| Full suite with PostgreSQL 16.16 | 3,274 passed, 0 failed, 11 skipped |
| Full suite without PostgreSQL | 2,664 passed, 0 failed, 353 skipped |
| Three tests that need special set-ups | Passed separately |
| Ruff, compile check, documentation links | Passed |
| CodeQL, Trivy, `pip-audit`, `npm audit` | See above |
| Secret scan of 1,124 commits | 43 matches, all test values or ordinary code |

The skipped tests need the other database or a special set-up. No test was removed or
weakened.

**Simulated**

| Check | Result |
| --- | --- |
| Install v0.40.1 from GitHub, then upgrade with the unmodified `upgrade-kaya.sh` | Passed. All 133 tables unchanged. The saved secret, password and custom file still work |
| Documented rollback | Passed. v0.40.1 runs, and no table differs |
| New installation with `install-kaya.sh` | Passed |
| `phase7d`: install, SQLite upgrade, restart, outage, backup and restore | Passed, after the fix below |
| `phase9`: SQLite upgrade and recovery | All 45 scenarios passed |
| SSH, RDP with NLA, and VNC through Kaya in Chrome | Passed. A changed certificate, a wrong VNC password and a user without access were refused |
| Record an RDP session, play it and export it as MP4 | Passed |

The candidate image came from a local copy of the registry, because it is not published.
These runs used the commits before the runbook fix, which changes only runbooks. `phase7d`
first failed because a CI-only file started two migrations at once. Production files were
never affected.

**Not tested**

- Two-node High Availability on real nodes, and Windows RDP.
- Security Centre with a real PatchMon server, and every other real integration.
- The upgrade of a copy of a real installation.
- An image that GitHub built, and the GitHub workflows on these commits.

## Repository cleanup

131 files were removed: 95 outputs of old test runs, and 36 unused screenshots, scripts,
images and fonts. Together they were about 3.8 MB. The
[cleanup inventory](release-audit-cleanup.csv) lists each one with its reason. Git history
still contains them.

- The 27 `review-switch/` screenshots were archived outside the repository and checked by
  checksum before removal.
- No test, fixture, migration, guide or recovery tool was removed. Tests with identical
  content were kept.
- `IBMPlexSans-Regular.woff2` was kept, because a Secure Send test names it.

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
delete the `_1` files. This can wait until after v0.41.0.

**`remote_manager_settings.html`** is not shown by any page, but
`tests/test_module_tabs.py` reads it. Suggestion: remove the file and that one line of the
test together.

## Changes

| Commit | Subject |
| --- | --- |
| `ddb93f8` | Remove unused files and tidy ignore rules |
| `ac86aa3` | Harden recording conversion and flagged code paths |
| `5fb4f5d` | Scan JavaScript and workflows with CodeQL |
| `4564151` | Move Kaya's image to Debian 13 |
| `661b850` | Add missing third-party licences and notices |
| `edde8df` | Stop upgrade-only services racing Kaya in CI |
| `2f8c038` | Add release acceptance and rules from this audit |
| `51ed05f` | Stop runbook text adding HTML attributes |

The commit with this report follows them. `git diff --stat cf2d43f..dev` lists every file.

**Migrations and compatibility:** these commits add no migration. The head is
`20261223_01`. Upgrading from v0.40.1 runs the migrations that were already on `dev`. API,
settings and Compose files for users are unchanged. RDP and VNC recordings that are not
WebM are now refused. Kaya's own recorder makes only WebM.

**Version:** `v0.41.0`, starting with `v0.41.0-rc.1`, because Security Centre is a new
module. The [release notes](ReleaseNotes/RELEASE_NOTES_NEXT.md) are drafted. The install and
upgrade scripts accept only stable versions, so the checklist has separate steps for the
`-rc` build.

Merge the code and documentation together. The README tells users to download
`upgrade-kaya.sh` from `main`, which has the old version until then.

## Security impact

- **Components:** runbook display, session recording upload and export, backup folder
  checks, DNS redirects, Kaya's base image, and the CodeQL workflow.
- **Sign-in and permissions:** unchanged.
- **Input checks:** stricter for runbook text, recordings and DNS return addresses.
- **Secrets and personal data:** none added. Export errors no longer show server paths.
- **Tests:** hostile input tests added for every fix and for the application alerts.
- **Remaining risk:** the conditions at the top of this page.
