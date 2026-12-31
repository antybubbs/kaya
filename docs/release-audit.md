# Release readiness: v0.41.0

v0.41.0 was published on 31 December 2026. See the [release results](#release-results-31-december-2026).

| | |
| --- | --- |
| Candidate | [`v0.41.0-rc.1`](https://github.com/antybubbs/kaya/releases/tag/v0.41.0-rc.1), commit `4065bf546fb876d5274c335f47abb42f680c8dd9` |
| Image | `ghcr.io/antybubbs/kaya:v0.41.0-rc.1`, digest `sha256:339400a29fb569ae1d14d9e3b6d50e5f5077aef7a20b18d32be1594bc207172d` |
| Version | v0.41.0. The owner approved the merge and publication on 31 December 2026 |

**Result: approved for release by the owner.** The recommendation was a CONDITIONAL PASS, and the owner
has made the four decisions in the next table. The automated results are good, and the owner has
accepted the upgrade and High Availability. The logging part of KAYA-RDP-001, an earlier finding in Kaya's own code,
is [corrected](security/FOLLOW_UPS.md#rdp-and-vnc-session-tokens), and so is the logging of
[other tokens](security/FOLLOW_UPS.md#other-tokens-in-addresses). Earlier versions of this
report left out the findings of the v0.25 and v0.27 reviews. They are now in the
[register](security/FOLLOW_UPS.md#findings-in-kayas-own-code).

| Condition | Decision, 31 December 2026 | Next step |
| --- | --- | --- |
| Security risks | R1 to R13 and K1 to K6 accepted for this release, with the controls and review dates in the [risk table](security/FOLLOW_UPS.md#risks-accepted-for-v0410) | Review on those dates, and again for v0.41.1 |
| Debian data | D1, the [position](security/FOLLOW_UPS.md#position-for-v0410), accepted. Debian has not given permission | The owner sends the [question](security/FOLLOW_UPS.md#debian-security-data-licence) |
| Other acceptance tests | Release approved, knowing that some [sections have no owner result](#owner-acceptance) | Record any later result |
| Publication | Approved through [pull request 110](https://github.com/antybubbs/kaya/pull/110) | Repeat steps 1, 4 and 7 of [section A](release-acceptance.md#a-installation-and-upgrade) with the published release |

**Accepted by the owner on 31 December 2026**

- The upgrade mechanism, after a live test.
- High Availability, after a real node failure. It is no longer Beta.
- The use and distribution of Kaya's [logo and branding](#brand-images).
- Deferring the [Pillow vulnerability](security/FOLLOW_UPS.md#pillow-cve-2026-137940) to v0.41.1, due in
  early January 2027. It stays visible in About Kaya and in CI.

**Decisions made by the owner on 29 December 2026**

- Keep the official guacd and PostgreSQL images. Kaya will not build its own guacd image.
- Keep MP4 export, but only where the server can enforce its file protection.
- Leave the performance capture files until after v0.41.0.

## Release results, 31 December 2026

| Item | Value |
| --- | --- |
| Release | [v0.41.0](https://github.com/antybubbs/kaya/releases/tag/v0.41.0), marked as latest |
| Commit | `cedf232beb634e4463cdf1458fe899661b21b681`, the merge of pull request 110. It contains `v0.41.0-rc.1`, and only two documents differ from it |
| Image | `ghcr.io/antybubbs/kaya:v0.41.0` and `latest`, digest `sha256:b8ba23d47179695b8ff647dcc5e0e275100d2488332fb695fa9263df8a1f0e26` |

These checks used the published files on disposable Ubuntu 24.04 systems with made-up data. They are
simulated, not owner tests.

| Check | Result |
| --- | --- |
| Published image | 550 files identical to the commit |
| CI, Docker and Database Integration on `main` | Passed |
| Security checks on `main` | Failed, only for Pillow, `gosu` and guacd. 24 CodeQL alerts open, none dismissed |
| New installation with the README command | Passed in 1 minute 22 seconds |
| One-time setup, then `sudo kaya-upgrade` from v0.40.1 | Passed in 1 minute 7 seconds. A second run changed nothing |
| Data after the upgrade | No table lost a row. Of 134 tables, six differ: the schema version, and records that Kaya writes while it runs. A saved secret opens and a password works |
| Update notice | v0.40.1 finds v0.41.0 |

## Owner acceptance

Live results that the owner reported on 31 December 2026, for the sections of the
[checklist](release-acceptance.md#owner-checklist). The owner did not state the build or the individual
steps, so only what was reported is recorded. The automated and simulated checks
[below](#release-candidate-results-31-december-2026) do not count as owner tests.

| Section | Result | Reported |
| --- | --- | --- |
| A. Installation and upgrade | Upgrade passed | The live DEV upgrade. A new installation, the rollback and steps 10 to 16 were not mentioned |
| C. High Availability | Passed | A real node failed, service moved to Node 2, and later returned safely to the preferred node. A failure while Kaya is stopped (step 12) was not mentioned |
| B, D, E, F, G, H, I, J | No result reported | Automated tests cover parts of these areas, but nobody has reported a live test |

## Release candidate results, 31 December 2026

These are for `v0.41.0-rc.1`. The sections after this one are the history of earlier commits.
Only documents have changed on `dev` since the candidate.

| Check | How | Result |
| --- | --- | --- |
| CI, Docker, Database Integration, RC Release Readiness (Tier A and B) | Automated | Passed on GitHub |
| Security checks | Automated | Failed, only for the known Pillow, `gosu` and guacd findings. The same 30 advisories as before |
| CodeQL | Automated | 24 open alerts, [listed below](#codeql-alerts). None dismissed |
| Full suite without PostgreSQL | Automated | 2,955 passed, 0 failed, 380 skipped. Run before the Site Administration fix. GitHub then ran its own suites on the exact commit |
| Full suite with PostgreSQL | Automated | Last run on 30 December, before the candidate: 3,539 passed. Not repeated. GitHub's PostgreSQL tests passed on the candidate |
| Published image | Automated | 550 files identical to the commit. The revision label matches |
| New installation, with the `-rc` steps of the [checklist](release-acceptance.md#a-installation-and-upgrade) | Simulated | All containers healthy, and `/setup` opens |
| Upgrade from v0.40.1 with the same steps, with made-up data | Simulated | 134 tables compared. Only the schema version and the Flow Collector's running status differ. A saved secret opens and a password works |
| Rollback to v0.40.1 | Simulated | Every table identical after the restore. The secret and password work |
| High Availability pages, Optional Features and Site Administration in a signed-in browser | Simulated | No Beta label. Turning High Availability on and off, and saving settings, work. 60 screenshots in both themes at 1920, 1280 and 390 pixels, without overflow. A viewer cannot open Site Administration. Pages of a deployed cluster were not shown, because the test had no real nodes |
| `sudo kaya-upgrade` | Real | Passed on the owner's DEV system. It does not install `-rc` builds, so repeat steps 1, 4 and 7 of section A when v0.41.0 is published |
| Merge into `main` | Automated | No conflicts. The result is identical to `dev` |

One high finding is new since 29 December:
[CVE-2026-159452](security/FOLLOW_UPS.md#high-cves-by-package) in SQLite, with no fix and no
known route through Kaya. High CVEs are now 48 in Kaya's image, 17 in the Agent's and 56 in
PostgreSQL's.

## GitHub results

The results for the newest commit are on
[its checks page](https://github.com/antybubbs/kaya/commits/dev).

**Earlier commits, 29 December 2026**

| Workflow | `e4bab45` | `f592ea0` |
| --- | --- | --- |
| CI | Passed | Failed: three new sandbox tests |
| Docker | Passed | Passed |
| Database Integration | Passed | Failed: a false alarm in one check |
| RC Release Readiness, Tier A and B | Passed | Passed |
| Security checks | Failed, as documented below | The same |

Both failures were in the tests, not in Kaya, and are fixed:

- **CI:** the tests run Python in place of FFmpeg. GitHub keeps its Python in `/opt`, which the
  sandbox blocks, as it should. The tests now use a Python in a system folder.
- **Database Integration:** the check for a fallback to SQLite failed on any log line with the
  word "fallback". During the planned database outage, a function named
  `fallback_due_monitors` was logged. The check now compares the SQLite file and Kaya's
  recorded database state.

| Security job | Result | Reason |
| --- | --- | --- |
| CodeQL | Passed | 24 open alerts, [listed below](#codeql-alerts) |
| Kaya image, Docker Agent image, npm | Passed | |
| Python packages | Failed | Pillow CVE-2026-137940 only |
| PostgreSQL image | Failed | Fixable findings, all in `gosu` |
| guacd image | Failed | Unsupported base system |

No gate, threshold or alert was changed. The security workflow stays red until upstream
fixes arrive, so read its report instead of its colour.

## Security before and after

| | Before this work | 29 December 2026 |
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
| The MP4 converter ran with Kaya's keys and could read all of Kaya's files | Only together with a flaw in FFmpeg. None is known in the formats that it accepts | FFmpeg is [isolated](security/FOLLOW_UPS.md#ffmpeg-isolation). MP4 export is off where the server cannot do that |
| **Save settings** in Site Administration, and the buttons that enable High Availability and Backup Manager, did nothing for administrators with access to the Uptime module. Found on 31 December 2026 | A fault, not a security flaw. Also in v0.40.1. Empty required fields in a hidden form stopped the browser | The fields no longer block the page. Kaya still checks them, in the browser and on the server. Tested in a browser, with a regression test |
| Flagging a DNS query from a client's page returned an error after saving | A fault, not a security flaw. Also in v0.40.1 | Fixed, with a test |

The runbook flaw was in no CodeQL alert. It was found while checking whether the
JavaScript alert was really false. Every other place where Kaya's scripts build HTML was
then checked, and all of them escape their values.

### CodeQL alerts

Tests are in `tests/test_security_alert_regressions.py` unless another file is named.

These are GitHub's results. The scan of the tested code on this machine finds the same ones:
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
| Debian security data | **Open.** No licence found. Kaya downloads it from Debian at runtime. The image and the current source files have none: the test samples are now invented. The [alternatives](security/FOLLOW_UPS.md#alternatives-checked-on-29-december-2026) are less accurate. A question to Debian is drafted, not sent |
| Brand images | Origin confirmed, and use and distribution approved, by the owner on 31 December 2026. See [below](#brand-images) |

A test fails if a bundled component has no licence or notice. It passes for this version.

### Brand images

All files in `app/static/brand/` were added by the owner's Git account. "Origin" is what the
file itself says.

| Image | File | Size | Added | Used for | Origin |
| --- | --- | --- | --- | --- | --- |
| <img src="../app/static/brand/Login%20page%20image.png" width="160" alt="Sign-in page picture"> | `Login page image.png` | 1536 × 1024 | 14 July 2026 | Sign-in page | Made with OpenAI's image generator on 14 July 2026, according to its signed content credentials. No logo or text in it |
| <img src="../app/static/brand/kaya-app-icon-1024.png" width="64" alt="App icon"> | `kaya-app-icon-1024.png` | 1024 × 1024 | 27 June 2026 | Installed app icon | Nothing stated |
| <img src="../app/static/brand/kaya-apple-touch-icon-180.png" width="64" alt="Apple touch icon"> | `kaya-apple-touch-icon-180.png` | 180 × 180 | 27 June 2026 | iPhone and iPad icon | Nothing stated |
| <img src="../app/static/brand/kaya-favicon-512.png" width="64" alt="Icon, 512 pixels"> | `kaya-favicon-512.png` | 512 × 512 | 27 June 2026 | Browser and app icon | Nothing stated |
| <img src="../app/static/brand/kaya-favicon-192.png" width="64" alt="Icon, 192 pixels"> | `kaya-favicon-192.png` | 192 × 192 | 27 June 2026 | Browser and app icon | Nothing stated |
| <img src="../app/static/brand/kaya-favicon-32.png" width="32" alt="Icon, 32 pixels"> | `kaya-favicon-32.png` | 32 × 32 | 27 June 2026 | Browser icon | Nothing stated |
| <img src="../app/static/brand/kaya-favicon.svg" width="64" alt="Browser icon"> | `kaya-favicon.svg` | SVG | 27 June 2026 | Browser icon | Nothing stated. It contains a JPEG, not a drawing |
| <img src="../app/static/brand/kaya-favicon-192-transparent.png" width="64" alt="Transparent logo"> | `kaya-favicon-192-transparent.png` | 192 × 192 | 14 July 2026 | Logo in Kaya, Secure Send and emails | Nothing stated |

The commits call the icons the "approved Kaya logo image". The README also shows a logo that
is stored on GitHub, not in the repository.

**Owner's statement, 31 December 2026:** Kaya's original logo and branding were created using
ChatGPT under the direction of Anthony Hales, the project owner. The owner approves their use
and distribution as part of Kaya. Third-party fonts and icons remain subject to their
respective licences, listed in [Third-party notices](../THIRD_PARTY_NOTICES.md).

## Test results

All data was made up. No live system was used. These runs used the code at `1a8e23c`.

**Automated**

| Check | Result |
| --- | --- |
| Full suite with PostgreSQL 16.16 | 3,301 passed, 0 failed, 11 skipped |
| Full suite without PostgreSQL | 2,691 passed, 0 failed, 353 skipped |
| Three tests that need special set-ups | Passed separately |
| Docker Agent tests | 7 passed |
| Ruff, compile check, rebuilt CSS, release files, documentation links | Passed |
| CodeQL on this machine | 24 alerts, the same ones as on GitHub |
| Trivy, `pip-audit`, `npm audit` | No new findings |
| Secret scan of the 15 newest commits | No leaks. The earlier full scan of the history found only test values and ordinary code |

The full suite covers sign-in, permissions, Security Centre, PatchMon, Pi-hole, VLAN/IP Manager,
network discovery and High Availability with sample data. The skipped tests need the other
database or a special set-up. No test was weakened.

**Simulated**

| Check | Result |
| --- | --- |
| Install v0.40.1 from GitHub, then upgrade with the unmodified `upgrade-kaya.sh` | Passed. The saved secret, password and custom file still work. The table comparison was not valid, see [below](#integrity-review-30-december-2026) |
| Documented rollback | Passed. v0.40.1 runs. The table comparison was not valid, see [below](#integrity-review-30-december-2026) |
| New installation with `install-kaya.sh` | Passed |
| `phase7d`: install, SQLite upgrade, restart, outage, backup and restore | Passed |
| `phase9`: SQLite upgrade and recovery | All 45 scenarios passed |
| SSH, RDP with NLA, and VNC through Kaya in Chrome | Passed. An untrusted certificate, a wrong VNC password and a user without access were refused |
| Record an RDP session, play it and export it as MP4 | Passed, with a read-only container |
| Recordings without the kernel protection | Passed. MP4 is refused with the reason, and WebM downloads. Checked in both themes, on desktop and phone sizes |
| Every page of an installation without integrations | 110 pages opened without an error |
| Documented DEV upgrade with GitHub's own images, `cf2d43f` to `e4bab45`, and back | Passed on an earlier commit. The table comparison may not have been valid, and was not repeated for these builds |

The image for v0.41.0 came from a local copy of the registry, because it is not published.

**Not tested**

- Two-node High Availability on real nodes, and Windows RDP.
- A real PatchMon, Pi-hole or router, and every other real integration.
- The upgrade of a copy of a real installation.

## DEV build for acceptance

GitHub publishes an image for every pushed commit, for amd64 only:

`ghcr.io/antybubbs/kaya:dev-<first 12 characters of the commit>`

Follow [Upgrade a DEV installation](deployment.md#upgrade-a-dev-installation), which finds the
newest one, then the [owner checklist](release-acceptance.md#owner-checklist). The owner's
installation was not touched.

## Upgrade script

The owner's live test on 29 December 2026 found that an upgrade could leave the Flow Collector
on its old version, where it restarted endlessly. The cause was the separate Compose profile
used up to v0.40.0. The upgrade script for v0.41.0 had the same fault and still reported success.
The earlier readiness assessment missed it.

The script now updates that collector, brings unedited Compose files up to date, supports DEV
builds, and backs up Kaya's keys. It also checks disk space, a second upgrade running at the same
time and the database schema first. It was tested in disposable Docker engines, with made-up data:

| Scenario | Result |
| --- | --- |
| The owner's case: DEV build with the old collector restarting | One healthy collector on the DEV image, same address, still enabled |
| v0.28.0, v0.28.2, v0.31.0 and v0.40.0 to v0.40.1, with and without `.env` | Passed. Data and settings kept |
| v0.40.1 to v0.41.0, rollback and new installation | Passed. No existing table changed |
| Edited Compose file, override file, custom folder, ports and proxy address | Kept |
| Edited Compose file that lacks something the new release needs | Refused with a list of what is missing. Nothing changed |
| DEV installation, newest build, chosen build, unpublished build | Passed. The unpublished build was refused |
| Stable to DEV, and back to a release older than the database | Needs confirmation. The older release was refused |
| Failed download, interruption, failed start, busy port, second upgrade | Nothing lost. Running it again finished the upgrade |
| Documented rollback, with and without a database restore | Passed |

Not tested: High Availability pairs, Podman and external PostgreSQL.

## Repository cleanup

132 files were removed: 95 outputs of old test runs, and 37 unused screenshots, scripts,
images, fonts and one page template. Together they were about 3.8 MB. The
[cleanup inventory](release-audit-cleanup.csv) lists each one with its reason. Git history
still contains them.

- The 27 `review-switch/` screenshots were archived outside the repository and checked by
  checksum before removal.
- No test, fixture, migration, guide or recovery tool was removed at that time.
- On 31 December 2026 another 11 unused files were removed: nine old one-off scripts, a key
  generator that nothing used and an editor file. Two tests were removed because each had an
  identical twin. The guacd certificate probe and the Security Centre browser check were kept.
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
| `c286a49` | Run MP4 export with only the access it needs |
| `7b3ab33` | Remove the unused settings template and test the live page |
| `f592ea0` | Report GitHub results and prepare owner acceptance |
| `3b3ba31` | Refuse MP4 export without file protection |
| `79fd246` | Replace Debian excerpts with invented data |
| `1a8e23c` | Check SQLite fallback by state, not by a word in the log |

The commit with this report follows them.
`git diff --stat cf2d43f..dev` lists every file.

**Migrations and compatibility:** the commits in this table add no migration. The head was
`20261223_01` then, and is `20261230_02` now. Upgrading from v0.40.1 runs the migrations that were already on `dev`. API,
settings and Compose files for users are unchanged. RDP and VNC recordings that are not
WebM are now refused. Kaya's own recorder makes only WebM. MP4 export now needs Linux 6.2 or
later on the Docker host.

**Version:** `v0.41.0`, starting with `v0.41.0-rc.1`, because Security Centre is a new
module. The [release notes](ReleaseNotes/RELEASE_NOTES_v0.41.0.md) are ready. The install and
upgrade scripts accept only stable versions, so the checklist has separate steps for the
`-rc` build.

Merge the code and documentation together, and publish the release straight afterwards. The
README's one-time setup downloads `kaya-launcher.sh` from `main`, so it works only after the
merge. Between the merge and the release, a stable upgrade stops without changing anything,
because the v0.40.1 script is too old to hand over to.

## Integrity review, 30 December 2026

This covers the changes on `dev` after the results above: `17b8f24`, with the corrections
listed here. All data was made up, and no live system was used.

**Corrected**

| Problem | Effect | Correction |
| --- | --- | --- |
| Matching noticed withdrawn CVEs only by their number | One CVE withdrawn while another was reinstated was missed. Any change in the number rechecked every host | Kaya compares the CVEs themselves, and rechecks only the hosts that they concern |
| CodeQL alerts 84 and 85 | None. See the [register](security/FOLLOW_UPS.md#codeql-alerts) | The redirects use the stored host |
| A saved `upgrade-kaya.sh` could be older than the release it installs | Newer checks and progress messages were missing | The documented command always uses the target version's own script |
| The first draft of that command passed the download straight to `sudo bash` | A download ran as root without being checked | The command saves the script, compares it with GitHub's record and checks its syntax before it uses `sudo` |
| A stable upgrade relied on tags to keep the files and the image together | A mismatch would not have been noticed | The script uses the release's exact commit, checks every file against GitHub's record of it, and refuses an image from another commit |
| The rollback guide did not find the backup made by the v0.40.1 script | The restore step failed | The guide finds both kinds of backup |

**A correction to this report.** The table comparisons above were made with a command that
could not report a difference. They were repeated with one that does, which was confirmed by
changing a record on purpose.

| Check | Result |
| --- | --- |
| Full suite with PostgreSQL 16.16 | 3,539 passed, 0 failed, 20 skipped |
| Full suite without PostgreSQL | 2,848 passed, 0 failed, 363 skipped |
| v0.40.1 to this version, 134 tables compared by column | Only the schema version differs. Restoring the new backup, and rolling back, gave identical tables |
| Documented upgrade from v0.40.1 in `/home/homelab`, then the documented rollback | Passed. Only records that Kaya writes while it runs differ, such as the audit log |
| The saved v0.40.1 script, then the documented rollback and command | Passed. After the rollback every table was identical |
| Stable to a chosen DEV build, then to the newest, with GitHub's own images | Passed |
| Interrupted downloads, invalid settings, an unpublished commit, an older build, two upgrades at once, and a script replaced while it runs | Stopped safely, or finished correctly |
| The final command on v0.40.1 in `/home/homelab`, as a normal user. The first download was interrupted, cut short, and altered | `sudo` was never used, according to its own log. Nothing changed |
| The same faults in the script that the upgrade fetches next, and an image from another commit | Stopped. The altered script never ran, and Kaya was not changed |
| The final command without faults, with `--check`, and repeated | Passed |
| New installation, `phase7d`, and all 45 `phase9` scenarios | Passed |
| CodeQL on this machine | 24 alerts, the earlier ones. The same scan finds 84 and 85 in `17b8f24` |
| Retire and reinstate in a signed-in browser, both themes, desktop and phone sizes | Passed. A viewer is refused |
| Ruff, rebuilt CSS, one migration head, links, secret scan of the changes | Passed |
| `pip-audit` | Pillow CVE-2026-137940 only, as before |

The image for v0.41.0 came from a local copy of the registry, and its scripts from this
computer, because neither is published. The rows about the final command were run after the
others, which used an earlier form of it. GitHub's record is not a signature. It shows that a
file is the one in the repository, not who put it there. The assessment at the top has not changed.

**The `kaya-upgrade` command.** The long command was replaced the same day with
`sudo kaya-upgrade`, after a [one-time setup](deployment.md#set-up-the-upgrade-command). It
starts the same upgrade script, which did not change. Tested on Ubuntu 24.04 with v0.40.1 in
`/home/homelab`:

| Check | Result |
| --- | --- |
| Setup with an interrupted, altered or missing download | `sudo` was never used |
| Upgrade with interrupted or altered files, without a network, and with unprotected settings | Stopped. Nothing changed |
| v0.40.1 to v0.41.0, and again | Passed. The second run changed nothing |
| v0.40.1 to a chosen DEV build after confirmation, then `sudo kaya-upgrade` | Passed. It stayed on DEV and installed the newest build |
| A newer version of the command, then an older one | It updated itself, and did not go back |

The command itself, and v0.41.0, were served from this computer because neither is published.
The DEV images and scripts were GitHub's own.

## Security impact

- **Components:** runbook display, session recording upload and export, the MP4 converter, backup folder
  checks, DNS redirects, Kaya's base image, and the CodeQL workflow.
- **Sign-in and permissions:** unchanged.
- **Input checks:** stricter for runbook text, recordings and DNS return addresses.
- **Secrets and personal data:** none added. The MP4 converter no longer receives Kaya's
  keys, and export errors no longer show server paths. Export is refused where its file limits
  cannot be enforced.
- **Tests:** hostile input tests added for every fix and for the application alerts.
- **Remaining risk:** the [risk table](security/FOLLOW_UPS.md#risks-accepted-for-v0410).
