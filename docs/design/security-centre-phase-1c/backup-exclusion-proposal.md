# Proposal: leave rebuildable vulnerability data out of PostgreSQL backups

Status: approved in principle by the Owner on 22 December 2026. Implemented on 22 December 2026 as a separate, uncommitted change awaiting review.
A separate change from Phase 1C, for review on its own.

## The seven tables

Checked against the models on 22 December 2026. None holds anything typed in by a
user, any configuration, any asset relationship or any history. No other table
has a foreign key into any of them.

| Table | Columns | Rebuilt from |
|---|---|---|
| `security_vulnerabilities` | CVE text, scores, KEV details, per-CVE host totals | CVE List and CISA downloads; totals recalculated from `security_findings` |
| `security_vulnerability_aliases` | Other ids for a CVE, with the feed | Downloads |
| `security_advisories` | Distribution status and fixed version per CVE and source package | Ubuntu and Debian downloads |
| `security_package_sources` | Debian binary-to-source package index | Debian package index download (signature verified) |
| `security_packages` | Distinct package name and version per release, and the source package matched | PatchMon evidence, which is backed up |
| `security_subject_packages` | Which host has which package, and the installation evidence | PatchMon evidence, which is backed up |
| `security_package_matches` | Which package version is affected by which CVE | Matching, from the tables above |

Still backed up, because it can't be replaced: configuration, source settings and
their stored credentials (encrypted), feed settings and schedules, PatchMon
imports, package evidence and History, inventory subjects, asset mappings, and
`security_findings`, which holds each result's first-seen, last-seen and resolved
times.

## The change

1. The PostgreSQL backup command adds `--exclude-table-data` for each of the seven
   tables. Their structure stays in the backup, so restore and migrations work as
   before.
2. The restore procedure runs the existing restore fence
   (`mark_restored_requires_revalidation`) after `pg_restore`. It isn't run today
   (found during this review), so a restored database currently starts with
   Security Centre active. With the fence, nothing is downloaded or polled until
   an administrator validates the sources and reactivates Security Centre.
3. Nothing else changes. SQLite backups copy the whole file and keep everything.

## How the rebuild respects existing controls

- The check for missing data runs only while Security Centre is active and
  intelligence is on (`is_enabled`). After the fence, that is only after
  revalidation and reactivation.
- Sources an administrator turned off keep their setting and aren't downloaded.
- Findings are never resolved because data is missing. Hosts wait until their
  advisories are complete. Kernel findings wait for CISA's list. Rejected CVEs stay
  rejected until the CVE List is back. All three are covered by tests in Phase 1C.

## Without internet access

Downloads fail with a stored error code and retry with growing delays. Hosts show
"This host hasn't been checked yet"; the settings page shows each source failing
and why; existing findings and their history stay as they were. Nothing is shown
as safe.

## Already tested (21 December 2026)

A real backup without the seven tables was 0.8 MB instead of 15.6 MB. It restored
with `pg_restore --exit-on-error` into an empty database. Kaya downloaded and
matched everything again in 95 s. Every rebuilt table had its original row count,
and all 1,211 findings kept their result and first-seen time.

## Still to test before adopting it

- Restore with no network access: pages show intelligence as unavailable, every
  finding is unchanged after several scheduler cycles, and the rebuild completes
  once the network returns.
- Restore with the fence: nothing runs before revalidation, and the rebuild starts
  after reactivation.
- The backup worker script (`kaya_postgres_backup_worker.sh`) and its
  verification (`pg_restore --list`) with the exclusions.
- Documentation: deployment guide, Security Centre guide and Functional
  Specification.
