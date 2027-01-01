# Security follow-ups

Open security items for v0.41.0. Reviewed 31 December 2026: no new fix is available for any of
them, and one high finding was added, CVE-2026-159452 in `libsqlite3-0`.

## Risks accepted for v0.41.0

These tables list the open security findings for v0.41.0. On 31 December 2026 the owner accepted
each numbered row, R1 to R13, K1 to K6 and D1, for this release only. The acceptance depends on the
controls and review dates shown. It does not carry over: review every row again for v0.41.1 or
any later release. No alert was dismissed and no advisory suppressed.

### Deferred by the owner

| Reference | Component | Severity | Exposure in Kaya | Controls | Upstream fix | Decision | Deadline |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CVE-2026-137940 | Pillow 13.0.0 | Medium | Not reachable. Kaya never loads `ImageMath` | Photos are limited to PNG, JPEG, GIF and WebP | None released. Merged for 13.1.0 | **Deferred to v0.41.1** by the owner on 31 December 2026. Not suppressed | Early January 2027. Check for 13.1.0 on 2 January, then weekly |

### Accepted findings in bundled software and code scanning

These have no fix that Kaya can install today.

| No. | Reference | Component | Severity | Exposure in Kaya | Controls | Upstream fix | Decision, 31 December 2026 | Review |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| R1 | Unsupported base, no CVE list | Official `guacamole/guacd:1.6.0`, Alpine 3.18 | Unknown | **Reachable** from a hostile RDP or VNC host | No host port, unprivileged user, [isolated container](#guacd-160-on-alpine-318). Connect only to trusted hosts | No release. [Pull request 740](https://github.com/apache/guacamole-server/pull/740) is open | Accepted with the trusted-hosts condition | Monthly, first on 29 January 2027, and at each guacd release |
| R2 | No CVE: FFmpeg reads recordings | FFmpeg in Kaya's image | Not rated | **Reachable** through its WebM, VP8 and VP9 code. No known flaw there | Administrators only. [Isolated](#ffmpeg-isolation), and off when it cannot be | Not applicable | Accepted | At each FFmpeg advisory for those formats |
| R3 | CVE-2026-146838 | `libc6` in the Kaya, Agent and PostgreSQL images | High | No known route. Less certain than the others, because every program uses this library | Read-only Kaya container, no privileges | None from Debian | Accepted | 29 January 2027 |
| R4 | CVE-2026-115490, CVE-2026-116375 | `libmbedcrypto16` in Kaya's image | Critical | Not reachable. FFmpeg's streaming support is blocked | FFmpeg isolation | None from Debian | Accepted | 29 January 2027 |
| R5 | CVE-2026-60002 | `openssh-client` in Kaya's image | Critical | Not reachable. Kaya runs only `ssh-keyscan`, not `ssh` | Sessions use another library | None from Debian | Accepted | 29 January 2027 |
| R6 | CVE-2026-6653 | `libxml2` in the Kaya and PostgreSQL images | Critical | Not reachable. Kaya parses no XML and uses no XML features of PostgreSQL | FFmpeg isolation. PostgreSQL has no host port | None from Debian | Accepted | 29 January 2027 |
| R7 | [47 other CVEs](#high-cves-by-package) | Debian packages in Kaya's image | High | No known route | Read-only container, unprivileged user, no new privileges | None from Debian | Accepted as a group | 29 January 2027 |
| R8 | [16 other CVEs](#high-cves-by-package) | Debian packages in the Docker Agent image | High | No known route | None are in the Agent's own code | None from Debian | Accepted as a group | 29 January 2027 |
| R9 | CVE-2025-68121 and [29 more](#high-cves-by-package) | `gosu` in `postgres:16.16` | 1 critical, 29 high | Not reachable. `gosu` only switches user at start | PostgreSQL has no host port | Fixed in Go, but no official image has it | Accepted. Install the next official 16.x image after testing | 29 January 2027, and at each 16.x image |
| R10 | [26 other CVEs](#high-cves-by-package) | Debian packages in `postgres:16.16` | High | Not through Kaya | PostgreSQL has no host port and needs a password | None from Debian | Accepted as a group | 29 January 2027 |
| R11 | CodeQL 68, 69, 80, 81, 82, 83 | Developer script, release workflow, runbook editor | High | False positives | [Evidence for each](../release-audit.md#codeql-alerts) | Not applicable | Accepted as false positives. The alerts stay open in GitHub | When the code changes |
| R12 | CodeQL 2, 3, 4, 6, 24, 25, 26, 31, 34, 39, 40, 41, 60, 66, 73, 76, 77 | Redirects inside Kaya | Medium | False positives. Every redirect starts with a fixed Kaya path | [Evidence for each](../release-audit.md#codeql-alerts), with tests | Not applicable | Accepted as false positives. The alerts stay open in GitHub | When the code changes |
| R13 | CodeQL 74 | High Availability helper listens on all addresses | Medium | Intended. DHCP needs it | Tied to one interface, and closes after the check | Not applicable | Accepted as intended. The alert stays open in GitHub | When the code changes |

"Reachable" and "not reachable" describe Kaya's code on 29 December 2026. The scans also
list medium, low and unrated CVEs: 489 in Kaya's image (including Pillow's), 127 in the Agent's and 218 in
PostgreSQL's. Kaya's release checks cover high and critical findings only, so those were not
examined one by one.

`npm audit` and the secret scan report nothing.

### Findings in Kaya's own code

Two earlier reviews, the [v0.25 audit](INITIAL_SECURITY_AUDIT.md) and the
[v0.27 register](../../security-review/FINDINGS_REGISTER.md), still show findings as open. Each
one was compared with the code on 31 December 2026. These remain:

| No. | Reference | Severity | What remains | Controls | Decision, 31 December 2026 |
| --- | --- | --- | --- | --- | --- |
| K1 | [KAYA-RDP-001](#rdp-and-vnc-session-tokens) | High when recorded. Now limited | The address of an RDP or VNC session contains the remote user name and password, encrypted with Kaya's key. Your own reverse proxy can log that address | Kaya's logs no longer contain it. It works only for the same signed-in user and host, by default for 10 minutes. Reading the password needs Kaya's encryption key | Accepted for v0.41.0. Replace the token with a one-time reference afterwards |
| K2 | KAYA-HA-001 | High when recorded. Now limited | While a node gives up DHCP, for up to 60 seconds, its next role change waits | The original delays and checks on becoming active are gone. A node never turns DHCP on by itself. The owner's cluster passed a real node failure on 31 December 2026 | Accepted |
| K3 | KAYA-SEC-005 | Medium | Requests to Pi-hole follow redirects and have no size limit | Only administrators set the address. Requests time out | Accepted, and correct after v0.41.0 |
| K4 | KAYA-SEC-008 | Medium | Remote hosts, assets and licences have no permissions of their own. Access depends on role and module | Module permissions. Secret Vault and Secure Send check each item | Accepted as the design. Give accounts only to people you trust |
| K5 | KAYA-SEC-009 | Medium | The encryption key is stored in the same data folder as Kaya's files | The database is in a separate volume. Upgrade backups are private | Accepted. Keep backups private |
| K6 | KAYA-SEC-013, 014 | Low | Pages allow inline styles. Some error messages from Pi-hole and Docker hosts are shown as received | Scripts are limited to Kaya's own | Accepted |

Closed by later work: KAYA-BG-001, KAYA-DB-001, and KAYA-SEC-001 to 004, 006, 007, 010, 011, 012
and 016.

### High CVEs by package

Kaya's exposure to each package is in the
[security guide](../security.md#kaya-application-image).

| Package | CVEs | Images |
| --- | --- | --- |
| `util-linux` | CVE-2026-76642, 78408, 78409, 78410 | Kaya, Agent, PostgreSQL |
| `libsqlite3-0` | CVE-2026-119373, 119374, 119379, 119586, 154739, 154740, 159452 | Kaya, Agent, PostgreSQL |
| `dpkg`, `libacl1`, `systemd` libraries, `perl-base` | CVE-2026-91094, 54369, 16742, 9538 | Kaya, Agent, PostgreSQL |
| `ncurses` | CVE-2025-69720 | Kaya, Agent, PostgreSQL |
| `gpgv` or `gnupg` | CVE-2026-24882 | Kaya, PostgreSQL |
| Kerberos libraries | CVE-2026-137717, 144713, 144715 | Kaya, PostgreSQL |
| `libxml2` | CVE-2026-74860, 86138, 86140, 86142, 86143, 86144 | Kaya, PostgreSQL |
| `libexpat1` | CVE-2026-113351, 115506, 117610, 118370, 137992 | Kaya |
| `openssh-client` | CVE-2026-59999, 60000, 106553, 106555, 106583 | Kaya |
| `libcjson1` | CVE-2026-16554, 29036, 67215, 67216, 87933 | Kaya |
| `libsndfile1`, `libtiff6` | CVE-2026-37555, 52490 | Kaya |
| `libx11-6`, `libxi6`, `libxrender1` | CVE-2026-88806, 109089, 109090, 88807 | Kaya |
| `gosu` (Go) | CVE-2025-61726, CVE-2025-61729, CVE-2026-25679, 27145, 32280, 32281, 32283, 33811, 33814, 33818, 39820, 39821, 39822, 39836, 42499, 42504, 56853, 56858, 56859, 56860, 56862, 78667, 78669, 97031, 97044, 97048, 97049, 97053, 111943 | PostgreSQL |

**CVE-2026-159452,** published on 24 December 2026, is a memory error in SQLite's full-text
search (FTS5). It needs a crafted database and a full-text query. Kaya has no such query. Its
production database is PostgreSQL, and it opens SQLite files only to upgrade an old installation
or restore an old backup. Debian calls it a minor issue and has no fix for Debian 13.

### Other decisions

| Item | Decision by the owner, 31 December 2026 | Next step |
| --- | --- | --- |
| [Owner acceptance tests](../release-audit.md#owner-acceptance) that have no recorded result | Release approved without them | Record any later result |
| D1: [Debian security data](#debian-security-data-licence) has no stated licence | [Position](#position-for-v0410) accepted. Debian has not given permission | Send the question to Debian |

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

- **Checked 31 December 2026:** the advisory (GHSA-rr9w-vmjp-9cg9) covers 13.0.0 and
  earlier and lists no fixed version. 13.0.0 is still the latest release on PyPI. The
  2 January date is upstream's plan, not proof, so step 1 below comes first.
- **Reachable:** no. The flaw is in `ImageMath` division and modulo, which Kaya
  and its libraries never load. Photo uploads are also limited to the decoder
  for their validated type, so TIFF files are not parsed.
- **Decision, 31 December 2026:** the owner deferred the fix to v0.41.1, due in early January
  2027. It no longer blocks v0.41.0. This replaces the decision to hold the release.
- **Decision, 28 December 2026:** use the official Pillow 13.1.0 release,
  which upstream has scheduled for 2 January 2027. The fix is already merged
  ([pull request 10641](https://github.com/python-pillow/Pillow/pull/10641),
  commit `f1d7ae17507a9131ee5f7599dd045a6ef4d40e08`). 13.0.0 is the latest release
  until then. A backport onto 13.0.0 was tested and works, but was not adopted.
- **Until then:** the CVE stays visible in About Kaya, and the Python audit job in
  CI stays red. There is no CI exception and no suppression, so read that job's
  report for new findings instead of relying on its status. Keep the photo decoder
  limits, and do not use `ImageMath`.

### Upgrade to 13.1.0, in v0.41.1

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
- **Upstream, checked 31 December 2026:** 1.6.0 is the latest release. The upstream `latest` image, rebuilt on
  31 December 2026, still uses Alpine 3.18. A move to Alpine 3.24 is proposed in
  [pull request 740](https://github.com/apache/guacamole-server/pull/740)
  (GUACAMOLE-1891). It is open since 13 November, one maintainer has approved it, and it
  has no release date.
- **Until then:** connect only to trusted hosts, and stop the `guacd` service
  where RDP and VNC are not used.
- **Decision, 29 December 2026:** the owner keeps the official image. Kaya will not build or
  maintain its own. Move to the first official release on a supported base, after RDP and
  VNC tests.

**Isolation, checked on 29 December 2026**

| Area | Result |
| --- | --- |
| User | `guacd`, number 1000, with no active Linux capabilities |
| Privileges | Not privileged. Docker's default system call filter applies |
| Host access | No published port and no mounted folder |
| Secrets | None in its environment |
| Network | Only the Kaya network. Port 4822 has no sign-in of its own, so other containers there can use it. It can also reach them, including PostgreSQL, which needs a password |
| File system | Writable, but the user cannot change system files |

Kaya's own services set `no-new-privileges`, but guacd does not, and its image has programs
such as `su` that can raise privileges. Setting it for guacd is a possible small improvement.
A test container started normally with it, but sessions were not tested. It was not changed
for v0.41.0.

**Alternatives that were considered:** a Kaya image from Alpine's packages worked in tests, but
Kaya would have to rebuild and check it every week. RDP failed with AlmaLinux packages. Debian
and Ubuntu have only guacd 1.3.0. None is planned.

## RDP and VNC session tokens

**Corrected on 31 December 2026.** Kaya hid the token in Uvicorn's access log, but Uvicorn writes
WebSocket addresses to another log. The token of each RDP and VNC session was therefore in the
output of `docker compose logs kaya`. This also affects v0.40.1. Kaya now removes these tokens
from every log message and error trace in its process, whichever library writes it. The rest
of each message stays.

| Log | Result, with real RDP and VNC sessions and made-up passwords |
| --- | --- |
| Kaya, including Uvicorn and refused or failed sessions | 12 tokens before, none after. The same number of lines |
| Kaya's Guacamole bridge, guacd, PostgreSQL and the audit log | None, before and after |
| Secure Send gateway, the only proxy that Kaya provides | It does not carry these sessions |
| Your own reverse proxy | **Can still record them.** See [Proxy logs](../deployment.md#proxy-logs) |

**What remains:** the token is still in the address between the browser and Kaya, and can be used
again until it expires. Older logs can still contain tokens: see
[Logs from v0.40.1 and earlier](../deployment.md#logs-from-v0401-and-earlier). Work required
after v0.41.0: give the browser a random one-time reference, and keep the encrypted details
in Kaya.

## Other tokens in addresses

**Corrected on 31 December 2026**, with the same redaction. It also affects v0.40.1. All of Kaya's
addresses were checked for credentials, and each kind was used for real on the previous and the
corrected build, with made-up accounts:

| Credential | Lines in Kaya's logs before | After |
| --- | --- | --- |
| Password reset link | 6 | None |
| Shared Wallboard link | 8. A test also showed it in the audit log after an internal error | None |
| Secure Send link | 2, and 1 in the audit log: opened on Kaya's own address, or as a WebSocket | None |
| Single sign-on codes and account-link invitations | None | None |
| Session cookies, passwords and two-factor secrets | None | None |

The first-run setup token is shown in the log on purpose. It stops working once the first
administrator exists. **What remains:** your own reverse proxy can record these addresses, and
older logs can still contain them. See [Proxy logs](../deployment.md#proxy-logs).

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

**Required protection:** the file limits use Landlock version 3, which needs Linux 6.2 or
later on the Docker host. Older versions cannot stop a file from being emptied. Kaya checks
this before each export, and the converter checks it again before FFmpeg starts. Without it,
MP4 export is off, with a message that says why. Recordings can still be played and downloaded
as WebM. Debian 12's standard kernel (6.1) and the original kernel of Ubuntu 22.04 (5.15) are
too old.

**What remains:** Landlock cannot block UDP, and TCP only from version 4. FFmpeg runs as the
same user as Kaya, so a taken-over FFmpeg could stop Kaya's process.

A separate container was considered. It would add a service, a shared volume and a queue to
protect a feature that only administrators can use, so it is not planned. FFmpeg's
unused libraries still count in scans. Removing them needs a custom FFmpeg build that Kaya
would have to maintain.

## gosu in the PostgreSQL image

Checked 31 December 2026: there is no PostgreSQL 16.17, the official image has not been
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
- `.kaya-upgrade-backup-<timestamp>-<pid>/`, the previous Compose files and `.env`, Kaya's
  encryption key and the database password

The backup worker only prunes `kaya-*.dump` files at the top of the backup
directory. The new folders therefore use disk space and keep password hashes
and keys until an administrator deletes them.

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

`test_vulnerability_recovery.py` and `test_security_centre_hosts.py` were added to the
PostgreSQL tests in `ci.yml` on 30 December 2026.

## Discovery review confirmations never appear

Found 30 December 2026. An older defect, not caused by adopting devices without a MAC
address.

- **What happens:** **Adopt discovery** and **Dismiss** on the review page act at once.
  Their confirmation question is never shown.
- **Cause:** `danger_zone.js` looks for `data-confirm-action` on the form.
  `hardware_discovered_device_review.html` puts it on the buttons.
- **Effect:** a mis-click isn't caught. Access, CSRF and conflict checks are unaffected, and
  the server still requires the checkbox for a device without a hardware identifier.

Work required: move the attribute to both forms. Done when a signed-in browser test shows
each question, and cancelling changes nothing.

## Network Traffic matches older monitoring by IP address only

Found 1 January 2027 by reading the code, while correcting Asset Manager's VLAN matching.
Not reproduced, and deliberately not changed with that correction.

- **Where:** `app/services/device_traffic.py`, the `legacy_monitors` lookup that gives each
  observed address its monitoring status.
- **Possible effect:** if an address is managed in several VLANs, one VLAN's older per-IP
  monitoring status may be shown for a device in another.
- **Not known:** whether stored traffic is affected, or only the displayed status.

Work required: a separate investigation with the same address in two VLANs. Done when the
effect is confirmed or ruled out, and any fix has the owner's approval.

## A managed IP record can list a different MAC address

Found 1 January 2027 by reading the code, while correcting Asset Manager's VLAN matching, and
reproduced the same day with synthetic data for Static and Dynamic records. **Corrected on 1 January
2027. The owner accepted the correction the same day.**

- **What happened:** when one managed record matched a discovery's address and VLAN, adoption
  linked it even if the record listed a different MAC address. After an address was reused, the
  new device's asset was linked to the previous device's record without a warning.
- **Now:** the record isn't linked, and the review page shows both MAC addresses. The exception is
  when an administrator had already confirmed both for the same asset. See
  [When the MAC addresses differ](../asset-discovery.md#when-the-mac-addresses-differ).
- **Existing links:** Data Integrity reports them as **Asset may not match its managed IP record**.
  Nothing is repaired automatically. Changed managed static links stay with the older check,
  **Assignment no longer matches its origin**. Tests confirm that it finds a changed MAC address, type
  or address, and a deleted record.
- **Tests:** `tests/test_asset_mac_mismatch.py`, `tests/test_asset_discovery_postgres.py` and
  `tests/test_data_integrity.py`, on SQLite and PostgreSQL.

Work required: after the upgrade, an administrator runs a Data Integrity audit and reviews any links
it reports.

## Network Traffic context copies an asset's managed IP link

Found 1 January 2027 during the MAC address correction. Not changed there, and not investigated yet.

- **What happens:** when an administrator confirms a Network Traffic source for an asset, Kaya adds
  a second assignment and copies the managed IP link of the first. If that link was wrong, the copy is
  wrong too. Kaya doesn't compare MAC addresses at that point.
- **Effect:** closing the first link leaves the copy open. Data Integrity reports each of them
  separately. No new asset and record are brought together.
- **Where:** `confirm_asset_traffic_context` in `app/routers/hardware_assets.py`.

Work required: reproduce it, then decide whether to refuse a link that Data Integrity would report, or
to add the context without the managed IP link. Done when the owner has approved the behaviour and tests
cover it. Keep it separate from Native Network Scan.

## An asset's second MAC address can't be entered by hand

Recorded 1 January 2027. This is a limitation, not a fault.

- **Today:** an asset gets a confirmed MAC address only when an administrator adopts a discovery that
  reports it. An administrator can revoke a MAC address on the asset's page, but can't type one in.
- **Effect:** for a server with two network cards, each card must be discovered and adopted into the
  same asset before Kaya can treat both as one device. The first adoption of a card never qualifies.
  Until then a managed record that lists the other card's MAC address stays unlinked.
- **Without a DNS provider such as Pi-hole,** nothing reports MAC addresses, so this can't be done at all.

Work required: the owner decides whether administrators should be able to add a MAC address to an asset
themselves. That changes identity behaviour, so it needs its own approval and security review.

## Network Scan acceptance still to complete

Recorded 1 January 2027. The owner accepted the local results for the finished feature. Commit `e4d9c59`
was then pushed to `dev` and tested there. Network Scan has no planned release version.

| Check | Status for `e4d9c59` | What remains |
| --- | --- | --- |
| CI, Database Integration, Docker and RC Release Readiness | Passed | Repeat on the next push |
| Security checks | **Failed**, as on the commit before. Every dependency and image finding is the same: Pillow, the PostgreSQL image and guacd | Nothing for Network Scan. Those findings have their own sections here |
| CodeQL | The scan finished, with three new alerts: [86, 87 and 88](#codeql-alerts) | Corrected in Kaya's code. GitHub must scan the fix and close them |
| Upgrade with the published DEV image | Passed in disposable Docker engines. `sudo kaya-upgrade --dev` moved v0.41.0 and the DEV build before this one to `dev-e4d9c59ad26f`. Managed IP records, VLANs, assets, leases and encryption keys were unchanged, and scanning stayed off | The owner upgrades a real installation |
| High Availability | Passed: 691 tests with PostgreSQL, and the [overlap tests](#duplicate-scans-and-recovery) | Two real Pi-hole servers weren't used. See [section C](../release-acceptance.md#c-high-availability) |
| Owner live acceptance | **Not done** | The owner completes [section H](../release-acceptance.md#h-network-discovery-and-standalone-use), steps 9 to 14 |

Done when GitHub has closed the three alerts and the owner has completed the live acceptance.

### Duplicate scans and recovery

Tested on 1 January 2027 with separate processes that shared one PostgreSQL 16.16 database. Only the
network probe was replaced, except in the test with two containers, which ran the published image on a
network without a route.

| Situation | Result |
| --- | --- |
| A scan is due, and 2 or 6 processes look for it at the same moment, 150 times each | It ran exactly once each time |
| Two Kaya containers start together with one overdue schedule | One scan |
| Kaya is killed during a scan, and another scan is due | After about 70 seconds another process marked the first scan **Interrupted** and ran the next one. Nothing from the first was saved |
| Kaya is frozen for 78 seconds during a scan, then continues | Another process had taken over. The first saved nothing |

**Limits**

- **Kaya is supported with [one process](../../Kaya_Engineering_Standards/architecture/DEPLOYMENT_ARCHITECTURE.md#workers)
  that runs its background work.** These tests cover short overlaps, such as a restart or a replaced
  container. They don't make several Kaya servers a supported setup, and other background work isn't
  protected in the same way.
- **Clocks matter.** A scan counts as lost when it hasn't reported for 60 seconds, by the clock of the
  process that checks. Two servers whose clocks differ by more than that could close each other's running
  scan. On one server this can't happen, because its containers share a clock.
- **Kaya's High Availability feature** manages a pair of Pi-hole servers. A failover between them doesn't
  start, stop or move a scan.

## Discovered Devices shows other modules' data without their permission

Found 1 January 2027 while adding Network Scan results to Asset Manager. Older behaviour, and
deliberately not changed with that feature.

- **What happens:** anyone with Asset Manager access sees DNS clients, DHCP leases and Network Traffic
  observations under Discovered Devices, even without access to DNS Manager, VLAN/IP Manager or Network
  Traffic. This includes host names, MAC addresses, IP addresses, VLAN names and exporter addresses.
- **Different for scans:** Network Scan results need VLAN/IP Manager access, in the list, filters, counts and
  review page. The asset page also hides these sections from people without the module.
- **Limits:** people must be signed in and have Asset Manager access. Only an administrator can adopt.
- **Also check:** each of these sources is read up to its newest 5,000 rows, and the page doesn't say so.
- **Where:** `compose_discovered_devices` and `get_discovered_device` in
  `app/services/asset_discovery.py`, and the discovery routes in `app/routers/hardware_assets.py`.

Work required: a separate security assessment of whether each source should need its own module's
access, and what an administrator who adopts devices must still see. Done when the owner has chosen the
behaviour and tests cover each role.

## Two settings tests end with a server error

Found 1 January 2027 during Network Scan acceptance. Older behaviour, also in v0.41.0.

- **What happens:** **Test email** and **Test backup storage** in Site Administration do their work, then the
  result page fails with "Internal Server Error". The administrator never sees whether the test passed.
- **Cause:** both build their own page data instead of using `_settings_page_context` in
  `app/routers/admin.py`, so a value that the page needs is missing.
- **Already corrected:** the three Pi-hole connection pages had the same fault and were fixed during that
  acceptance, because connecting Pi-hole is one of the ways to start.

Work required: use the shared helper in both places. Done when tests show each result on the page.

## Intermittent endpoint traffic test

`test_postgres_concurrent_ingestion_sums_exactly` in `test_endpoint_traffic_accounting.py`
failed once in a full PostgreSQL run on 30 December 2026, and passed in every later run.

- **Cause:** unknown. The test waits 60 seconds for each thread but doesn't check that it
  finished, so a slow computer could cause it. That is a guess: a real counting error
  has not been ruled out.
- **CI:** not affected, because CI skips this test.

Work required: make the test report unfinished threads, then repeat it under load. Done when
the cause is known, and fixed if it is in Kaya.

## Debian security data licence

Kaya downloads Debian Security Tracker, DSA and DLA data from Debian to each
installation. No licence for that data could be found, and public access is not a licence.
See [Sources and licences](../modules/vulnerability-intelligence.md#sources-and-licences).

- **In Kaya's image:** none.
- **In Kaya's repository:** none in the current files. On 29 December 2026 the test excerpts
  and signed release files were replaced with invented data in the same formats. Earlier
  commits still contain the excerpts.

**Status:** the owner accepted the [position below](#position-for-v0410) on 31 December 2026. Debian has not been
asked yet, and has not given permission. The owner sends this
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
> and its container image do not contain the data.
>
> I could not find a licence for this data. Could you tell me:
>
> 1. Which licence or terms apply to the tracker data and the DSA and DLA lists?
> 2. Is it acceptable that each installation downloads and stores a copy for its own use?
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

### Position for v0.41.0

**Accepted by the owner: release without waiting for Debian's answer.** This is a practical judgement, not
legal advice.

- **Kaya does not distribute the data.** Each installation downloads it from Debian's public
  addresses, and only after an administrator turns on vulnerability intelligence.
- **Results name Debian as the source,** and the guide says that no licence was found.
- **Send the question above** at the time of the release. If Debian objects or sets terms, follow
  them in the next patch release, or remove the source.
- **Do not switch to OSV.** It is less accurate, and its terms rest on the same Debian data.

**What remains:** Debian has not confirmed that this use is allowed.

## CodeQL alerts

GitHub's scan of `e4bab45` on 29 December 2026 shows 24 open alerts on `dev`: 6 high and
18 medium. Before, there were 27, with 8 high. The scan now also covers JavaScript and the
workflows. The result matches the local scan made before the push.

Each alert, with its cause, evidence and test, is in the
[release audit](../release-audit.md#codeql-alerts).

**Alerts 84 and 85, 30 December 2026.** The scan of `17b8f24` added two medium alerts,
`py/url-redirection`, on the redirects after retiring and reinstating a host. They could not
be exploited: the address is a fixed Kaya path, and the host number from the request must be a
whole number. The redirects now use the number of the stored host, as Kaya's other
redirects do, and a test covers them. GitHub closes the alerts when it scans the fix.

**Alerts 86, 87 and 88, 1 January 2027.** The scan of `e4d9c59` added three medium alerts,
`py/url-redirection`, on the redirects after starting a network scan, saving its schedule and changing
results. They could not be exploited: the address is a fixed Kaya path, the VLAN number must be a whole
number of an existing VLAN, and the filter and action must be on a fixed list. The redirects now use the
number of the stored VLAN and Kaya's own copy of the listed words, and tests cover them. The alerts stay
open until GitHub scans the fix.

**Status:** nothing was suppressed or dismissed. On 31 December 2026 the owner accepted the remaining
ones for v0.41.0 and asked that they stay open in GitHub.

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
