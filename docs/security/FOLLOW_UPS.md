# Security follow-ups

Open items that Kaya's code cannot close alone. Reviewed 29 December 2026.

## Risks waiting for the owner

The owner decides each one separately for v0.41.0. Nothing here is accepted yet, except
where a decision and date are given. A decision for an earlier release does not carry over.

| Risk | Can Kaya reach it? | What limits it | Decision for v0.41.0 | Review when |
| --- | --- | --- | --- | --- |
| Pillow CVE-2026-137940 | No | Kaya never loads the affected module | Wait for 13.1.0 (28 December 2026) | 13.1.0 is released |
| 4 critical and 47 high CVEs in the Kaya image, with no fixes | No known route. One in `libc6` is less certain | Read-only container, unprivileged user, FFmpeg limited to WebM | | Debian publishes fixes |
| FFmpeg stays in the image | Yes, its WebM, VP8 and VP9 code | Only administrators can export recordings | | An FFmpeg flaw affects those formats |
| 16 high CVEs in the Docker Agent image, with no fixes | No known route | None are in the Agent's own code | | Debian publishes fixes |
| `gosu` and `libxml2` in the PostgreSQL image | Not through Kaya | Not on the host network. Kaya uses no XML features | | A new `postgres:16.x` image |
| guacd on Alpine 3.18, which is unsupported | Yes, from a hostile RDP or VNC host | Trusted hosts only. No host port. Unprivileged user | | See [the proposal](#guacd-160-on-alpine-318) |
| 20 of the 27 CodeQL alerts, and 4 newly visible ones | No | See [CodeQL alerts](#codeql-alerts) | | The code changes |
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
- **No upstream fix:** 1.6.0 is the latest release. The upstream `latest` image, rebuilt
  on 29 December 2026, and the main branch also use Alpine 3.18.
- **Until then:** connect only to trusted hosts, and stop the `guacd` service
  where RDP and VNC are not used.
- **Earlier decision, 28 December 2026:** the owner declined a custom guacd build and
  kept the official image. On 29 December the owner asked for supported alternatives.

### Proposal, not implemented

Publish a small `kaya-guacd` image that installs Alpine's own `guacamole-server` 1.6.0
packages on Alpine 3.25. Nothing is compiled. The existing `KAYA_GUACD_IMAGE` setting
selects the image, so changing back is one line.

A prototype was compared with the official image on 29 December 2026, through Kaya in a
real browser and with disposable targets:

| Check | Official | Prototype |
| --- | --- | --- |
| RDP with network-level sign-in (NLA) | Works | Works |
| Changed RDP certificate, or wrong password | Refused | Refused |
| VNC, and a wrong VNC password | Works, refused | Works, refused |
| Recording, playback and MP4 export | Works | Works |
| User without Remote Manager access | 403 | 403 |
| Trivy | 0, but the base is unsupported | 0 on a supported base |

SSH does not use guacd, so it is unaffected.

Points against it:

- Kaya would own the image: building, scanning and publishing it for each release.
- Alpine supports the section with these packages only until its next release, about every
  six months. The next move would be due around May 2027.
- It still contains FreeRDP 2.11.7.
- It has not been tested with a real Windows host, smart cards or audio.

| Choice | Result |
| --- | --- |
| A. Keep the official image and accept the risk | No work. Unsupported base. CI stays red |
| B. Publish `kaya-guacd`, after a Windows test | Supported base. Regular upkeep |
| C. Make guacd optional and off by default | Fewer installations exposed. Changes RDP and VNC for current users |

**Recommendation:** B, as its own change after v0.41.0, with A until then. The owner
decides.

## gosu in the PostgreSQL image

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

If there is no answer, the choices are to accept the risk, replace the excerpts with
made-up data, or release with the Debian source turned off.

## CodeQL alerts

GitHub shows 27 open alerts on `dev` at `cf2d43f`: 8 high and 19 medium. The local commits
after it resolve 7 of them, including 6 of the high ones. GitHub will show this only after
a push. The other 20 are false positives or accepted by design.

GitHub scanned only Python until now. Adding JavaScript and the workflows will show 4 more
alerts, all rated high. The total after a push should be 24: 6 high and 18 medium.

Each alert, with its cause, evidence and test, is in the
[release audit](../release-audit.md#codeql-alerts).

**Status:** nothing was suppressed or dismissed. The owner decides whether to dismiss the
remaining ones in GitHub.
