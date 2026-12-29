# Security follow-ups

Open items that Kaya's code cannot close alone. Reviewed 29 December 2026.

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
- **No upstream fix:** the upstream `latest` image and main branch also use
  Alpine 3.18, because the FreeRDP 2 build needs its OpenSSL 1.1 package.
- **Until then:** connect only to trusted hosts, and stop the `guacd` service
  where RDP and VNC are not used.
- **Decision, 28 December 2026:** the owner declined a custom guacd build. Kaya
  keeps the official image and accepts this risk for now.
- **Revisit when:** upstream publishes an image on a supported Alpine release, or
  a serious flaw is reported in guacd or a library it uses. Check both before
  each Kaya release, because the scanner cannot report them. Retest RDP
  certificate pinning, NLA, RDP and VNC before adopting a new image. CI keeps
  failing on the unsupported base until then.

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

Kaya downloads Debian Security Tracker, DSA and DLA data. No licence for that data
could be found. Kaya does not redistribute it, apart from short excerpts in
`tests/fixtures/vulnerability/`. See
[Sources and licences](../modules/vulnerability-intelligence.md#sources-and-licences).

**Status:** no decision yet. Before a public release, ask Debian for its terms, or
have the owner record that the risk is accepted.

## CodeQL alerts

GitHub shows 27 open alerts on `dev` at commit `cf2d43f`: 8 high and 19 medium. The
CodeQL job still passes, because it reports alerts without failing. 23 of them are
also on `main` in v0.40.1. The four new ones are 76, 77, 78 and 79.

Each alert was checked by hand on 29 December 2026. None was found to be
exploitable:

| Alerts | Rule | Why it is not exploitable |
| --- | --- | --- |
| 2, 3, 4, 6, 24, 25, 26, 31, 34, 39, 40, 41, 60, 66, 73, 76, 77 | URL redirection | Each redirect starts with a fixed Kaya path. The variable part is a number, an allowed value, a cleaned page name, an encoded value or a token with a fixed format. Alert 31 accepts a return address only below `/networking/dns-manager/clients/` |
| 12, 13, 14, 17 | Path injection | An administrator chooses a backup folder. Kaya resolves the path, including symbolic links, and refuses anything outside `/mnt/backups` |
| 27 | Stack trace exposure | The response contains one fixed sentence, not a stack trace |
| 68, 69 | Sensitive data in logs | A test script that refuses to run without a marker for a disposable database. It prints made-up data |
| 74 | Binding to all interfaces | The High Availability helper looks for other DHCP servers, which needs the broadcast address. The socket is tied to one network interface and closes after the check |
| 78, 79 | URL substring check | Test code only |

**Status:** all 27 stay open. Nothing was suppressed or dismissed. The owner can
dismiss them in GitHub with these reasons.
