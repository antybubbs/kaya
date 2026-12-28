# Security follow-ups

Open items that Kaya's code cannot close alone. Reviewed 28 December 2026.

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
- **Plan:** no fixed release exists; 13.0.0 is the latest. Pillow is not pinned,
  so rebuild the image when a fixed release appears, then confirm that
  `pip-audit` passes. Do not suppress the finding. Do not use `ImageMath` before
  then.

### Options for a temporary CI exception (not approved, not in place)

`pip-audit` fails on this finding, so the Python audit job stays red and could
hide a new finding. Any exception needs owner approval and the record required
by the [security standard](../../SECURITY_ENGINEERING.md#review-and-exceptions).

| Option | How it works | Drawback |
| --- | --- | --- |
| A. No exception | The job stays red until Pillow is fixed | A new finding is easier to miss |
| B. Exception with an expiry date (recommended) | A reviewed file lists the CVE, package, reason, owner and expiry. CI passes `--ignore-vuln` only before that date, still uploads an unfiltered report, and fails if the date passes or a fixed release exists | A small script to maintain and test |
| C. Plain `--ignore-vuln` in the workflow | One line | Never expires, and drops the finding from the report that About Kaya can use. Not recommended |

For option B, suggest an expiry of 30 days, renewed only by a new owner decision.
End it early if a fixed Pillow is released, or if Kaya or a library starts to use
`ImageMath`. The container scan needs no exception, because it fails only on
findings that have a fix.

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
