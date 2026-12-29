# Security follow-ups

Open items that Kaya's code cannot close alone. Reviewed 29 December 2026.

## Risks waiting for the owner

The owner decides each one separately for v0.41.0. Nothing here is accepted yet, except
where a decision and date are given. A decision for an earlier release does not carry over.

| Risk | Can Kaya reach it? | What limits it | Decision for v0.41.0 | Review when |
| --- | --- | --- | --- | --- |
| Pillow CVE-2026-137940 | No | Kaya never loads the affected module | Wait for 13.1.0 (28 December 2026) | 13.1.0 is released |
| 4 critical and 47 high CVEs in the Kaya image, with no fixes | No known route. One in `libc6` is less certain | Read-only container, unprivileged user, FFmpeg [isolated](#ffmpeg-isolation) | | Debian publishes fixes |
| FFmpeg stays in the image | Yes, its WebM, VP8 and VP9 code | Only administrators can export recordings. FFmpeg is now [isolated](#ffmpeg-isolation) | | An FFmpeg flaw affects those formats |
| 16 high CVEs in the Docker Agent image, with no fixes | No known route | None are in the Agent's own code | | Debian publishes fixes |
| `gosu` and `libxml2` in the PostgreSQL image | Not through Kaya | Not on the host network. Kaya uses no XML features | | A new `postgres:16.x` image |
| guacd on Alpine 3.18, which is unsupported | Yes, from a hostile RDP or VNC host | Trusted hosts only. No host port. Unprivileged user | | The owner answers [the proposal](#proposal-waiting-for-the-owner) |
| 24 CodeQL alerts | No | See [CodeQL alerts](#codeql-alerts) | | The code changes |
| Debian security data has no stated licence | Not a security flaw | Kaya does not distribute the data | | Debian answers |
| No two-node High Availability test on real systems | Not a security flaw | Automated tests only | | The [acceptance test](../release-acceptance.md#c-high-availability) is done |

## Release security evidence (NOT MET / DEFERRED)

About Kaya cannot collect GitHub Actions security reports by itself. GitHub
requires a signed-in account to download workflow artifacts, releases carry no
security manifest, and CI scans its own build rather than the published image.

Release workflow work required:

1. Scan the image that was published, by digest, after it is pushed.
2. Attach a manifest to the GitHub release: version, source commit, image
   digest, configuration digest, scan time, scanner version and findings.
3. Give only that job permission to write release assets.
4. Let Kaya fetch the manifest anonymously for its own version, with the
   existing fixed-host, size and redirect limits, and reject any manifest whose
   commit does not match the running build.

Done when a published release shows matching evidence without administrator
files, and a mismatched manifest is rejected by a test.

## Pillow CVE-2026-137940

- **Checked 29 December 2026:** the advisory (GHSA-rr9w-vmjp-9cg9) covers 13.0.0 and
  earlier and lists no fixed version. 13.0.0 is still the latest release on PyPI. The
  2 January date is upstream's plan, not proof, so step 1 below comes first.
- **Reachable:** no. The flaw is in `ImageMath` division and modulo, which Kaya
  and its libraries never load. Photo uploads are also limited to the decoder
  for their validated type, so TIFF files are not parsed.
- **Decision, 28 December 2026:** wait for the official Pillow 13.1.0 release,
  which upstream has scheduled for 2 January 2027. The fix is already merged
  ([pull request 10641](https://github.com/python-pillow/Pillow/pull/10641),
  commit `f1d7ae17507a9131ee5f7599dd045a6ef4d40e08`). 13.0.0 is the latest release
  until then. A backport onto 13.0.0 was tested and works, but was not adopted.
- **Until then:** the CVE stays visible in About Kaya, and the Python audit job in
  CI stays red. There is no CI exception and no suppression, so read that job's
  report for new findings instead of relying on its status. Keep the photo decoder
  limits, and do not use `ImageMath`.

### Upgrade to 13.1.0

1. Check that 13.1.0 is on PyPI and that its source contains the commit above.
2. Add `pillow==13.1.0` to `requirements.txt`. Pillow is currently installed only
   through `qrcode[pil]`, without a version of its own.
3. Rebuild the image. Run the full test suite, and check photo uploads and
   two-factor QR codes.
4. Confirm that `pip-audit`, Trivy and About Kaya no longer report the CVE.
5. Update this entry and the Pillow row in the [security guide](../security.md).

Keep the photo decoder limits after the upgrade. If 13.1.0 is delayed or does not
contain the fix, ask the owner to review this decision.

## guacd 1.6.0 on Alpine 3.18

- **Reachable:** yes, when RDP or VNC is used. guacd parses traffic from remote
  hosts with FreeRDP 2.11.7, LibVNCClient and OpenSSL 1.1.1u and 3.1.8, which no
  longer receive Alpine 3.18 fixes. A malicious or compromised remote host is
  the realistic source. guacd publishes no host port and runs as an unprivileged
  user, but other containers on the Kaya network can reach it.
- **Scanner result:** Trivy reports no vulnerabilities because Alpine 3.18 no
  longer receives advisories. Treat this as unknown, not clean.
- **Upstream:** 1.6.0 is the latest release. The upstream `latest` image, rebuilt on
  29 December 2026, still uses Alpine 3.18. A move to Alpine 3.24 is proposed in
  [pull request 740](https://github.com/apache/guacamole-server/pull/740)
  (GUACAMOLE-1891). It is open since 13 November, one maintainer has approved it, and it
  has no release date.
- **Until then:** connect only to trusted hosts, and stop the `guacd` service
  where RDP and VNC are not used.
- **Earlier decision, 28 December 2026:** the owner declined a custom guacd build and
  kept the official image. On 29 December the owner asked to resolve this before v0.41.0
  if possible, and for this comparison.

### Proposal, waiting for the owner

SSH does not use guacd, so none of this affects it.

| | A. Keep the official image | B. Kaya image from Alpine's packages | C. Wait for pull request 740 |
| --- | --- | --- | --- |
| Base | Alpine 3.18, unsupported | Alpine 3.25, supported until about May 2027 | Alpine 3.24, supported |
| Security | Known and future flaws in the base stay open and unseen | Fixes arrive with a rebuild, and scans are meaningful. FreeRDP stays at 2.11.7 | Like B, once released |
| Kaya's upkeep | None | Weekly rebuild and scan, and a new Alpine version about every six months | None |
| Size | 377 MB | 375 MB | Not known |
| Works with Kaya | Yes | Yes, in the tests below | Not tested |
| Processors | amd64, arm64 | Packages exist for both. Kaya publishes amd64 only | amd64, arm64 expected |
| Going back | | One line: `KAYA_GUACD_IMAGE` | |
| Available | Now | After a Windows RDP test | No date |

Other sources were ruled out:

- **AlmaLinux 10 with EPEL packages:** VNC and SSH worked, but every RDP connection failed.
  The cause was not found. The image was 1.19 GB.
- **Debian and Ubuntu:** only guacd 1.3.0, in old releases.
- **Fedora:** has 1.6.0, but each version is supported for about 13 months. Not tested.
- **Compiling guacd and FreeRDP in Kaya's own build:** Kaya would have to follow every
  security fix in them by hand.

**What B was tested with.** A prototype and the official image were compared on
29 December 2026, through Kaya in a real browser with disposable targets. Both gave the
same results: RDP with network-level sign-in, VNC, recording, playback and MP4 export
worked. A changed certificate, a wrong password and a user without access were refused.
Trivy found nothing in the prototype. A real Windows host, audio and smart cards were not
tested.

**What B needs:**

1. A Dockerfile in this repository. It installs `guacamole-server` 1.6.0 and its RDP and
   VNC packages, and compiles nothing.
2. A job in the Docker workflow that builds, scans and publishes it with each release,
   pinned by digest in `docker-compose.yml`.
3. A weekly rebuild and scan, because the fixes come from Alpine.
4. An automatic RDP and VNC connection test before publishing.
5. Dependabot for the Alpine version, and a reminder for each Alpine release.

**Recommendation:** B before v0.41.0, once the owner approves it and a Windows RDP test
passes. Treat it as temporary: return to the official image when a release contains
pull request 740. If B is not approved, the owner must accept the risk of A for v0.41.0.

## FFmpeg isolation

FFmpeg converts RDP and VNC recordings to MP4. A crafted recording could attack its WebM,
VP8 or VP9 code. No current CVE in the image is known to affect that code.

**Before:** FFmpeg inherited Kaya's environment, including its encryption key, and could
read every file that Kaya can.

**Now,** without a new service or container, each export runs with:

| Area | Limit |
| --- | --- |
| Formats | WebM with VP8 or VP9, video only, from a local file |
| Environment | No Kaya settings or keys |
| Files | Reads system libraries and that one recording. Writes only to a private folder |
| Resources | 4 GB of memory, 20 minutes of processor time, 64 open files, four threads |
| Exports | One at a time. An unfinished file is never served |
| Network | Only FFmpeg's local file access is allowed. The kernel also blocks TCP where it can |

These add to the container's own limits: a read-only system, an unprivileged user and no
way to gain privileges.

**What remains:** the file and TCP limits use Landlock, a Linux kernel feature. On a
kernel without it, those two do not apply, but the others do. Landlock cannot block UDP.

A separate container was considered. It would add a service, a shared volume and a queue to
protect a feature that only administrators can use, so it is not recommended. FFmpeg's
unused libraries still count in scans. Removing them needs a custom FFmpeg build that Kaya
would have to maintain.

## gosu in the PostgreSQL image

Checked 29 December 2026: there is no PostgreSQL 16.17, the official image has not been
rebuilt, and `gosu` 1.20 is the latest version. The owner's decision is to keep the
official image.

All 66 findings are in the Go code built into `gosu` 1.20, which only switches
user when the container starts. Fixes need a rebuilt upstream image. Move to
the next `postgres:16.x` image that contains one.

## libxml2 CVE-2026-6653 in the PostgreSQL image

This is the only critical Debian record in `postgres:16.16`.

- **Package:** `libxml2` 2.12.7+dfsg+really2.9.14-2.1+deb13u3. A crafted document
  type definition can cause a use after free. NVD rates it 9.8, Red Hat 5.9 and
  Ubuntu medium. Debian calls it a minor issue and lists no Debian 13 fix.
- **Reachable:** not through Kaya. The PostgreSQL server links the library, but
  only parses XML when a query uses its XML features. Kaya has no XML columns,
  XML queries or `xml2` extension. Someone who can already run SQL as Kaya's
  database user could reach it.
- **Mitigation:** keep PostgreSQL off the host network, as the supplied Compose
  file does, and protect the database password. Do not add XML columns, XML
  queries or the `xml2` extension.
- **Plan:** move to a newer `postgres:16.x` image once Debian ships a fix.

## Retention for upgrade backup folders

Each upgrade leaves two private folders that nothing removes:

- `postgres-backups/kaya-upgrade-<timestamp>-<pid>/`, a full database dump
- `.kaya-upgrade-backup-<timestamp>-<pid>/`, the previous Compose files and `.env`

The backup worker only prunes `kaya-*.dump` files at the top of the backup
directory. The new folders therefore use disk space and keep password hashes
until an administrator deletes them.

Work required: choose how many to keep, then prune only folders with these exact
names, after a later upgrade succeeds. Never prune the newest folder, a folder
from a failed upgrade, or anything reached through a symbolic link. Print what is
removed.

Done when tests show that old folders are removed and that the newest folder,
failed upgrades and unrelated files are kept.

## PostgreSQL tests that CI does not run

CI gives a PostgreSQL connection only to the test files named in `ci.yml` and
`database.yml`. Another 26 files have PostgreSQL tests that CI skips, or runs on
SQLite only. They cover asset identity and discovery, data integrity, DHCP,
network traffic, High Availability and parts of Security Centre.

On 28 December 2026 the whole suite was run by hand against PostgreSQL 16.16.
All 342 tests normally skipped for lack of a connection passed.

Work required: run these files in CI with a fresh, migrated database for each
file. Some fail or clash when they share one. Until then, repeat the manual run
before each release.

## Debian security data licence

Kaya downloads Debian Security Tracker, DSA and DLA data from Debian to each
installation. No licence for that data could be found, and public access is not a licence.
See [Sources and licences](../modules/vulnerability-intelligence.md#sources-and-licences).

- **In Kaya's image:** none.
- **In Kaya's repository:** short test excerpts with package names, versions and statuses
  only, and two signed release files. Debian's written explanations were removed on
  29 December 2026. Earlier commits still contain them.

**Status:** no decision yet. Ask Debian before the public release. The owner can send this
to `debian-legal@lists.debian.org`, with a copy to `team@security.debian.org`. The first
is a public list.

> Subject: Licence of the Security Tracker, DSA and DLA data
>
> Hello,
>
> I maintain Kaya, an open source (MIT) tool for managing home and small business
> infrastructure: https://github.com/antybubbs/kaya
>
> A coming release can compare installed Debian packages with your security data. Each
> installation downloads the Security Tracker JSON, the DSA and DLA lists and the package
> index directly from Debian, and shows results with attribution. Kaya's source code
> contains short excerpts (package names, versions and statuses) for automated tests.
>
> I could not find a licence for this data. Could you tell me:
>
> 1. Which licence or terms apply to the tracker data and the DSA and DLA lists?
> 2. May we include short excerpts in our MIT-licensed source code?
> 3. Is there attribution wording that you prefer, or a limit on how often to download?
>
> Thank you

### Alternatives checked on 29 December 2026

| Source | Stated terms | Effect on Security Centre |
| --- | --- | --- |
| Download from Debian at runtime, as now | None | Complete. Kaya redistributes nothing in its image |
| [OSV.dev](https://osv.dev/), Debian data converted by Google | CC BY 4.0. OSV adds that Debian's website licence covers the original material. That is OSV's view, not a statement by Debian | Less accurate |

For Debian 12 and 13, OSV has the same fixed and open results for almost every package:
292 of about 137,000 records differ. It lacks Debian's reasons for not fixing an issue in
11,226 records, such as "minor issue" or "postponed". Kaya shows those reasons in its
guidance.

**Recommendation:** keep downloading from Debian, send the question above, and do not
switch to OSV. The test excerpts are the only Debian data that Kaya redistributes. They
could be replaced with made-up data, which would leave only the two signed release files.

If there is no answer, the owner can accept the risk, replace the excerpts, or release with
the Debian source turned off.

## CodeQL alerts

GitHub's scan of `e4bab45` on 29 December 2026 shows 24 open alerts on `dev`: 6 high and
18 medium. Before, there were 27, with 8 high. The scan now also covers JavaScript and the
workflows. The result matches the local scan made before the push.

Each alert, with its cause, evidence and test, is in the
[release audit](../release-audit.md#codeql-alerts).

**Status:** nothing was suppressed or dismissed. The owner decides whether to dismiss the
remaining ones in GitHub.

## Performance capture, after v0.41.0

`app/core/performance_1.py` and `app/static/js/performance_capture_controls_1.js` are a
more complete version of performance capture. Nothing loads them. They are kept, and must
not be restored in v0.41.0.

**History**

| Date | Commit | What happened |
| --- | --- | --- |
| 17 October 2026 | `07277ef` | The complete version went live |
| 21 October 2026 | `e29455a` | The live file went back to an earlier version (`2f0073b`). The complete version was saved with `_1` in its name, and its discard button and endpoint were removed |
| 29 October 2026 | `4eb7f32` | Its tests, `test_performance_diagnostics_1.py`, were deleted |

**Why it was replaced is not recorded.** The commit message of `e29455a` is only
"Commited", and that commit also changes other features. The `_1` names suggest a saved
copy or an accidental return to the old file, but that is a guess. The owner may remember.

**Differences**

| | Live version | `_1` version |
| --- | --- | --- |
| Finished captures | Not kept for later | Up to four, for 15 minutes in the same session |
| Discard a capture | No | Yes |
| After it ends by itself, or the page is refreshed | Shown as expired | The result can still be opened |
| Errors | General message | Error type and database code, without private data |
| Status checks | Every second | Every two seconds |

**Work required:** decide whether to restore it. If so, restore its endpoint, button and
tests from Git with it, and check the endpoint's permission and CSRF protection. If not,
delete both files.
