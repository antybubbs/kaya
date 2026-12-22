# Phase 1C preflight: CVE and vulnerability intelligence

Status: **reviewed. Superseded by the Owner's revised requirements; see [the engineering document](../../modules/vulnerability-intelligence.md) for what was built.**
The mockups show the earlier page structure.
Checked on 21 December 2026 against `dev` at `9a4f1c9`, using the real feeds.
Mockups are in [mockups/](mockups/overview.html). Their data is invented.

## 1. Summary

The feature is feasible within Kaya's current design. Three things need a decision first:

1. PatchMon's package list can't prove that a package is still installed, so "Affected" needs a strict rule.
2. Debian matching needs one more official Debian file that isn't on the approved list.
3. The import should run in its own process, so it can't slow Kaya down.

Two governing documents, the *Security Centre Functional Specification* and the *Phase 0 Engineering Plan*, are not in the repository. This preflight follows the Phase 1C brief instead.

## 2. Source contracts

| | CVE List V5 | CISA KEV | Ubuntu OSV | Debian Security Tracker |
|---|---|---|---|---|
| File | Daily baseline zip, hourly delta zip | One JSON file | `osv-all.tar.xz` | `tracker/data/json` |
| Download | 707 MB baseline, 8.6 MB delta | 2 MB | 73 MB | 17.5 MB compressed |
| Unpacked | 3.6 GB | 2 MB | **14.4 GB** | 103 MB |
| Records | 450,865 (19,554 rejected) | 1,861 | 72,249 CVEs, 9,274 USNs, 57 LSNs | 91,030 across 4,320 source packages |
| Change check | Release list with SHA-256 | Git commit or file hash | ETag, 304 confirmed | Last-Modified, 304 confirmed |
| Licence | CVE Terms of Use: free to copy and redistribute if MITRE's copyright notice and licence are included | CC0 | CC BY-SA 4.0 | **Not confirmed**: Debian's server was overloaded |

What the contracts require:

- **CVE baseline.** It is a zip inside a zip. The downloaded file's SHA-256 matched the digest GitHub publishes. Downloads can resume.
- **CVE deltas.** Each hourly delta contains every change since that midnight, so only the newest one is needed. Every day also has a final `at_end_of_day` delta; files from 11 months ago are still available. Missed days are recovered by applying each day's final delta in order. A fresh baseline is needed only if one is missing.
- **CVE records.** Formats 5.0, 5.1 and 5.2 are all present. Scores can come from the assigning organisation or from CISA's added section. **175,653 published records (41%) have no CVSS score**, so "Not scored" is a normal state.
- **Ubuntu.** Records list binary package names. In 20,945 cases the fixed binary version differs from the fixed source version (kernels, .NET, Samba), so the binary version must be used. Fixes that need Ubuntu Pro are published separately. 3,920 records are withdrawn.
- **Debian.** It covers Debian 12, 13, 14 and unstable. **Debian 11 is no longer in the feed.** A fixed version of `0` means that release was never affected.
- **KEV.** It has no withdrawal marker, so a CVE missing from the newest file is treated as removed.

If Kaya only downloads and displays this data, the redistribution terms are met with an attribution page. Kaya must not ship a prebuilt catalogue without a separate licence review.

## 3. What PatchMon's inventory can and can't support

Kaya stores each package's name, installed version, available version and update flags. That is enough for useful matching, with these gaps:

| Gap | Evidence | Effect |
|---|---|---|
| Removed packages look installed | PatchMon's agent runs `dpkg-query -W` without the status field. After removing `passwd` in a Debian 12 container, the same command still listed it with a version. | An old version alone doesn't prove a host is affected |
| No source package name | Not in PatchMon's API or database. Debian advisories use source names only. | **82% of Debian 12 packages with tracker entries (10,662 of 13,019) have a different name from their source**, so most can't be matched without a name map |
| No architecture or repository | Not in the API | Architecture-specific and third-party packages can't be separated |
| Running kernel unknown | Several kernels can be installed at once | Kernel results can't be confirmed |
| Ubuntu Pro status unknown | Not in the API | Pro-only fixes must be labelled as such |

An upstream request to PatchMon for status, source name and architecture would close most of these. It isn't needed to start.

## 4. Proposed result rules

| Result | Rule |
|---|---|
| **Affected** | Supported release, known source package, installed version older than the distribution's fixed version, evidence current, **and** PatchMon also reports an update to at least that version. The last point proves the package is really installed. |
| **Potentially affected** | The version is affected but something can't be proved: no fix exists yet, PatchMon lists no matching update, the fix needs Ubuntu Pro, or it is a kernel package. The reason is always shown. |
| **Not affected** | The installed version is at or above the fixed version, or the distribution says the release isn't affected |
| **Unknown** | No package list, or the package can't be identified |
| **Unsupported** | No feed covers that system or release |
| **Stale evidence** | The host or the advisory feed is out of date |

- A package with no advisory is counted as "not checked", never as safe.
- Versions are compared with Debian's own ordering, including epochs, `~` and `+b1` rebuilds. The implementation will be tested against `dpkg` itself.
- Most entries have no fix: 17,082 of 21,881 non-kernel entries for Ubuntu 24.04. "Potentially affected" lists will be long, so confirmed and fixable results come first and "no fix yet" gets its own filter.

Supported at launch: Ubuntu 22.04, 24.04, 26.04 and 26.10; Debian 12 and 13.

## 5. Architecture

- **Reuse.** Each feed becomes a Security Centre source with its own sync state, so leases, fencing, retry delays, interruption records and restore checks work as they do for PatchMon. A failing feed doesn't stop the others.
- **Separate import process.** Parsing uses a full CPU core for up to a minute or more. In Kaya's current worker thread, that would compete with web requests and HA checks. The worker would start a low-priority child process instead, under the same lease. It adds no container or exposed port.
- **Batches.** Records are saved in batches with a checkpoint. A restart continues from the last batch, and importing the same data twice changes nothing. No transaction stays open during a download.
- **Matching** runs locally after an inventory or feed update, for changed hosts or packages only.
- **CVE-only use.** Activation currently requires a validated PatchMon source. It would accept PatchMon or vulnerability intelligence.

### Database

One migration that only adds empty tables: CVE records, aliases, distribution advisories, package names, host findings with their evidence, and import checkpoints. No existing table is rewritten, so upgrades stay fast. It would be tested in both directions on PostgreSQL and SQLite.

### Security

- Connections go only to a fixed list of hosts: `api.github.com`, `github.com`, `release-assets.githubusercontent.com`, `raw.githubusercontent.com`, `security-metadata.canonical.com` and `security-tracker.debian.org`. GitHub downloads redirect once, so that single redirect is allowed to its asset host only.
- **Nothing about local hosts or packages is sent.** Only complete public files are requested. The OSV.dev query service is not used, because it would reveal package lists.
- Limits apply to download size, unpacked size, file count, single-record size and time. The Ubuntu archive legitimately expands almost 200 times, so a plain compression-ratio check isn't usable. Archives are read as streams and never extracted to disk by name.
- Downloads go under `/app/data`, because the container's `/tmp` is limited to 128 MB. Free space is checked first.
- Upstream text is treated as untrusted, and links are limited to `https`.

## 6. Measured resources

| Measurement | Result |
|---|---|
| First download | about 810 MB |
| Later downloads | up to about 500 MB a day at the default schedule, less when files haven't changed |
| Temporary disk | about 1.5 GB during the first import; Kaya would require 2 GB free |
| Database size | **about 525 MB**, of which CVE records are 441 MB |
| Added to each PostgreSQL backup | about 95 MB, compressed |
| Parsing 60,000 CVE records, 1 CPU | 6 seconds, 375 MB peak memory |
| Reading 10.5 GB of the Ubuntu archive, 1 CPU | 45 seconds, 143 MB peak memory |
| Reading the Debian file, 1 CPU not enforced | 1 second, 406 MB peak memory |
| Newest CVEs page query | 68 ms |
| Text search, nothing found (worst case) | 303 ms without a search index |
| Advisories for one 600-package host | 29 ms |

94% of Ubuntu's rows are kernel variants. The size above keeps only the main kernel; installed variants would be added as needed.

These are prototype measurements on a fast desktop. They don't cover the real importer, Kaya's responsiveness during an import or low-power hardware. Those belong to acceptance testing.

## 7. Decisions needed

1. **"Affected" rule.** Require PatchMon to report the matching update, as in section 4? *Recommended.* Without it, more results would be confirmed, but some would be packages that were already removed.
2. **Debian package index.** Allow `deb.debian.org` and `security.debian.org` for the official package index (about 9 MB per release)? *Recommended.* Otherwise most Debian packages would be Unknown.
3. **Separate import process.** Approve the child process? *Recommended.*
4. **Backups.** Include the catalogue in database backups? *Recommended:* it adds about 95 MB to each and keeps restores simple. It could be downloaded again instead.
5. **Mockups.** Approve them, or list changes.

Also open: confirm Debian's data licence before release, and supply the two missing documents if they contain requirements beyond the brief.
