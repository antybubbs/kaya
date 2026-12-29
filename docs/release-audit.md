# Release readiness: v0.41.0

Reviewed 29 December 2026. The last public release is v0.40.1.

| | |
| --- | --- |
| Tested code | `7b3ab33` on `dev`. Later commits change only documentation |
| On GitHub | `e4bab45`, pushed on 29 December. The commits after it are local and wait for review |
| Proposed version | v0.41.0, starting with v0.41.0-rc.1. Neither is approved for publication |

**Assessment: not ready to publish yet.** The automated results are good, and no known flaw
in Kaya's own code is open. What remains needs the owner or upstream projects.

| Before | Needed | Who |
| --- | --- | --- |
| v0.41.0-rc.1 | Review and push the local commits, then check GitHub again | Owner approves, maintainer |
| v0.41.0-rc.1 | Decide on [guacd](security/FOLLOW_UPS.md#proposal-waiting-for-the-owner), so that the candidate has the final image | Owner |
| v0.41.0-rc.1 | Confirm the rights to the [brand images](#brand-images) | Owner |
| v0.41.0 | Pass the [acceptance checklist](release-acceptance.md#owner-checklist) on real systems | Owner |
| v0.41.0 | Install Pillow 13.1.0 once its fix is confirmed. Planned upstream for 2 January | Maintainer |
| v0.41.0 | Decide each [remaining risk](security/FOLLOW_UPS.md#risks-waiting-for-the-owner) and the [Debian data](security/FOLLOW_UPS.md#debian-security-data-licence) | Owner |

## GitHub results

Commit `e4bab45`, 29 December 2026.

| Workflow | Result |
| --- | --- |
| CI | Passed |
| Docker | Passed. Published only `dev` and `dev-e4bab4578703` |
| Database Integration | Passed |
| RC Release Readiness | Passed, Tier A and Tier B |
| Security checks | **Failed**, for the three documented upstream findings below |

| Security job | Result | Reason |
| --- | --- | --- |
| CodeQL | Passed | 24 open alerts, [listed below](#codeql-alerts) |
| Kaya image, Docker Agent image, npm | Passed | |
| Python packages | Failed | Pillow CVE-2026-137940 only |
| PostgreSQL image | Failed | Fixable findings, all in `gosu` |
| guacd image | Failed | Unsupported base system |

There was no unexpected failure. No gate, threshold or alert was changed. The security
workflow stays red until upstream fixes arrive, so read its report instead of its colour.

## Security before and after

| | Before this work | Now |
| --- | --- | --- |
| CodeQL alerts on GitHub | 27 open, 8 high. Python only | 24 open, 6 high. Python, JavaScript and workflows |
| Kaya image, critical CVEs | 12 | 4, none with a fix |
| Kaya image, high CVEs | 114 | 47, none with a fix |
| Docker Agent image | 0 critical, 16 high | The same, none with a fix |
| PostgreSQL image | 2 critical, 55 high | The same. The 30 fixable findings are in `gosu` |
| guacd image | Unknown: unsupported base | The same |
| Python packages | 1: Pillow | The same |
| npm packages | 0 | 0 |

Image details are in the [security guide](security.md#kaya-application-image).

**Upstream status on 29 December 2026**

| Component | Status |
| --- | --- |
| Pillow | 13.0.0 is the latest version. The fix is merged for 13.1.0 |
| PostgreSQL and `gosu` | No newer 16.x version or image. `gosu` 1.20 is the latest |
| guacd | 1.6.0 is the latest version. A supported base is proposed upstream, with no date |
| Debian packages in Kaya's image | Debian lists no fix for the critical and high CVEs |

### Flaws fixed

| Flaw | Impact | Fix |
| --- | --- | --- |
| Runbook text could add HTML attributes to a page. Since v0.19.0 | Needs an account that can edit runbooks. In a test page the script ran. With Kaya's browser policy it was blocked, but styling and other attributes were not | Both the server and the live preview changed. 20,000 random texts tested |
| A disguised RDP or VNC recording could pull another media file into the MP4 export | Needs access to Remote Manager, and an administrator to export it. Local media files only | Kaya checks uploads for WebM, and limits FFmpeg to local WebM, VP8 and VP9 |
| The MP4 converter ran with Kaya's keys and could read all of Kaya's files | Only together with a flaw in FFmpeg. None is known in the formats that it accepts | FFmpeg is [isolated](security/FOLLOW_UPS.md#ffmpeg-isolation) |
| Flagging a DNS query from a client's page returned an error after saving | A fault, not a security flaw. Also in v0.40.1 | Fixed, with a test |

The runbook flaw was in no CodeQL alert. It was found while checking whether the
JavaScript alert was really false. Every other place where Kaya's scripts build HTML was
then checked, and all of them escape their values.

### CodeQL alerts

Tests are in `tests/test_security_alert_regressions.py` unless another file is named.

These are GitHub's results for `e4bab45`. They match the local scan made before the push:
6 high and 18 medium. Nothing was dismissed.

**Resolved.** GitHub closed these.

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

**New, because JavaScript and workflows are now scanned.**

| Alert | Severity | Where and cause | Why it is not exploitable |
| --- | --- | --- | --- |
| 83 `js/xss` | High | `runbooks.js` 463: pasted HTML is parsed | The parser runs nothing. Only text is taken from it and put in a text box. The live preview that shows the text had the flaw described above, now fixed |
| 80, 81, 82 `actions/cache-poisoning` | High | `rc-release-readiness.yml` 85, 123 and 199: runs a chosen commit | Only people with write access can start it, the commit must already be on `dev`, and the workflow uses no cache |

## Licensing

| Item | Status |
| --- | --- |
| Kaya | MIT, unchanged |
| Guacamole, xterm.js and the CaskaydiaCove font | Licences were missing. Added |
| ECharts | `NOTICE` was missing. Added |
| Other scripts, fonts and icons | Checked and listed in [Third-party notices](../THIRD_PARTY_NOTICES.md). The exact version of the Inter font could not be confirmed |
| Python, npm and Debian packages in the image | Their licence files are in the image. All allow distribution with an MIT application |
| Debian security data | **Open.** No licence found. Kaya already downloads it from Debian at runtime, and the image has none. The [alternatives](security/FOLLOW_UPS.md#alternatives-checked-on-29-december-2026) are less accurate. A question to Debian is drafted, not sent |
| Brand images | **Open.** The owner must confirm the rights to the files [below](#brand-images) |

A test now fails if a bundled component has no licence or notice.

### Brand images

All files in `app/static/brand/` were added by the owner's Git account. "Origin" is what the
file itself says.

| File | Size | Added | Used for | Origin |
| --- | --- | --- | --- | --- |
| `Login page image.png` | 1536 × 1024 | 14 July 2026 | Sign-in page | Made with OpenAI's image generator on 14 July 2026, according to its signed content credentials. No logo or text in it |
| `kaya-app-icon-1024.png` | 1024 × 1024 | 27 June 2026 | Installed app icon | Nothing stated |
| `kaya-apple-touch-icon-180.png` | 180 × 180 | 27 June 2026 | iPhone and iPad icon | Nothing stated |
| `kaya-favicon-512.png`, `-192.png`, `-32.png` | As named | 27 June 2026 | Browser and app icons | Nothing stated |
| `kaya-favicon.svg` | | 27 June 2026 | Browser icon | Nothing stated. It contains a JPEG, not a drawing |
| `kaya-favicon-192-transparent.png` | 192 × 192 | 14 July 2026 | Logo in Kaya, Secure Send and emails | Nothing stated |

The commits call the icons the "approved Kaya logo image". The README also shows a logo that
is stored on GitHub, not in the repository.

**The owner should confirm:** who made the logo, and with which tool. That its terms allow
use in a public MIT project. That the logo does not copy another brand. Whether the logo
should be covered by the MIT licence or kept separate as a trademark.

## Test results

All data was made up. No live system was used. These runs used the code at `7b3ab33`, after
every fix.

**Automated**

| Check | Result |
| --- | --- |
| Full suite with PostgreSQL 16.16 | 3,292 passed, 0 failed, 11 skipped |
| Full suite without PostgreSQL | 2,682 passed, 0 failed, 353 skipped |
| Three tests that need special set-ups | Passed separately |
| Docker Agent tests | 7 passed |
| Ruff, compile check, documentation links | Passed |
| CodeQL on this machine | 24 alerts, the same ones as on GitHub |
| Trivy, `pip-audit`, `npm audit` | No new findings |
| Secret scan of the 11 newest code commits | No leaks. The earlier full scan of the history found only test values and ordinary code |

The skipped tests need the other database or a special set-up. No test was weakened. One
line that only read the removed template was deleted, and tests for the live page were
added.

**Simulated**

| Check | Result |
| --- | --- |
| Install v0.40.1 from GitHub, then upgrade with the unmodified `upgrade-kaya.sh` | Passed. All 133 tables unchanged. The saved secret, password and custom file still work |
| Documented rollback | Passed. v0.40.1 runs, and no table differs |
| New installation with `install-kaya.sh` | Passed |
| `phase7d`: install, SQLite upgrade, restart, outage, backup and restore | Passed |
| `phase9`: SQLite upgrade and recovery | All 45 scenarios passed |
| SSH, RDP with NLA, and VNC through Kaya in Chrome | Passed. An untrusted certificate, a wrong VNC password and a user without access were refused |
| Record an RDP session, play it and export it as MP4 with the isolated converter | Passed, with a read-only container |
| Remote Manager settings page in both themes, on desktop and phone sizes | Passed |
| Documented DEV upgrade with GitHub's own images, `cf2d43f` to `e4bab45`, and back | Passed. No table differs |

The image for v0.41.0 came from a local copy of the registry, because it is not published.

**Not tested**

- Two-node High Availability on real nodes, and Windows RDP.
- A real PatchMon, Pi-hole or router, and every other real integration.
- The upgrade of a copy of a real installation.
- An image that GitHub built from the local commits. They are not pushed yet.

## DEV build for acceptance

GitHub published the image for the pushed commit:

`ghcr.io/antybubbs/kaya:dev-e4bab4578703`
(`sha256:7addc1345916d41a5281926ccee1041861293a098c13e8a27785ae854b6886d0`, amd64)

Follow [Upgrade a DEV installation](deployment.md#upgrade-a-dev-installation), then the
[owner checklist](release-acceptance.md#owner-checklist). The owner's installation was not
touched.

This image does not have the isolated MP4 converter. Test recording and MP4 export (steps 7
to 9 of [Remote Manager](release-acceptance.md#d-remote-manager)) with the image that GitHub
builds after the local commits are pushed. To avoid testing twice, wait for that image and
for the guacd decision before you start.

## Repository cleanup

132 files were removed: 95 outputs of old test runs, and 37 unused screenshots, scripts,
images, fonts and one page template. Together they were about 3.8 MB. The
[cleanup inventory](release-audit-cleanup.csv) lists each one with its reason. Git history
still contains them.

- The 27 `review-switch/` screenshots were archived outside the repository and checked by
  checksum before removal.
- No test, fixture, migration, guide or recovery tool was removed. Tests with identical
  content were kept.
- `IBMPlexSans-Regular.woff2` was kept, because a Secure Send test names it.

- `remote_manager_settings.html` was removed after these checks. No page showed it, and its
  old address opens the live settings page. The live page has all of its fields. One test
  only read its text. The live page had no test for saving settings, so tests were added for
  every option.
- `performance_1.py` and `performance_capture_controls_1.js` are kept. The
  [follow-ups](security/FOLLOW_UPS.md#performance-capture-after-v0410) describe the
  differences and history, for a decision after v0.41.0.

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
| `e4bab45` | Add the release readiness report |
| `c286a49` | Run MP4 export with only the access it needs. **Not pushed** |
| `7b3ab33` | Remove the unused settings template and test the live page. **Not pushed** |

The commit with this report follows them and is not pushed.
`git diff --stat cf2d43f..dev` lists every file.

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

- **Components:** runbook display, session recording upload and export, the MP4 converter, backup folder
  checks, DNS redirects, Kaya's base image, and the CodeQL workflow.
- **Sign-in and permissions:** unchanged.
- **Input checks:** stricter for runbook text, recordings and DNS return addresses.
- **Secrets and personal data:** none added. The MP4 converter no longer receives Kaya's
  keys, and export errors no longer show server paths.
- **Tests:** hostile input tests added for every fix and for the application alerts.
- **Remaining risk:** the table at the top of this page.
