# Security Centre

**Kaya version:** `dev`
**Documentation version:** `dev`
**Last inspected:** 2026-12-30

Security Centre shows patch compliance and vulnerabilities for the hosts that an
inventory source reports, and publicly known vulnerabilities whether or not they
affect those hosts. It only reads. It never installs updates, changes hosts or
scans networks.

The user guide is [Security Centre](../guides/security-centre.md). Engineering
detail for vulnerabilities is in [Vulnerability Intelligence](vulnerability-intelligence.md).

## Status

| Part | Status |
|---|---|
| PatchMon inventory and patch compliance | Built (Phase 1A and 1B) |
| Background synchronisation with progress | Built |
| Native CVE intelligence for Ubuntu and Debian | Built (Phase 1C), awaiting review |
| Storing each unchanged package list once | Built (Phase 1C), awaiting review |
| Leaving public data out of PostgreSQL backups | Built (separate change), awaiting review |
| Pausing Security Centre after a restore or upgrade | Built (separate change) |
| Wazuh, Graylog and other detectors | Planned (Phase 1D and later), not built |

## Access

- The module appears in navigation only while it is active, and only for users
  with the separate `security_centre` module permission. Being an administrator
  doesn't grant it.
- Settings are in **System Settings → Site Administration → Security Centre** and
  need an administrator.
- Mapping a host to an asset needs an administrator who also has Security Centre
  and Asset Manager access. Asset names are shown only to users with Asset Manager
  access.
- Retiring, reinstating and deleting hosts needs an administrator who also has
  Security Centre access.
- Every form needs a CSRF token. Settings changes, synchronisation requests,
  update requests, mappings, host retirement and deletion, integration removal and data removal are audited.

## Pages and routes

| Route | Method | Who | Purpose |
|---|---|---|---|
| `/security-centre` | GET | Module permission | Overview: compliance, reporting health and, when on, vulnerabilities |
| `/security-centre/patch-compliance` | GET | Module permission | Hosts with their update counts; CSV export at `/export` |
| `/security-centre/hosts/{id}` | GET | Module permission | One host: packages, History, vulnerabilities |
| `/security-centre/vulnerabilities` | GET | Module permission | CVEs found in the hosts' packages |
| `/security-centre/threat-intelligence` | GET | Module permission | Newly published and known exploited CVEs |
| `/security-centre/cves/{CVE-ID}` | GET | Module permission | One CVE: each host's result and evidence, advisories |
| `/security-centre/sync-status`, `/security-centre/intelligence/status` | GET | Module permission | Progress as JSON, in fixed wording |
| `/security-centre/sources/{id}/sync` | POST | Module permission | Ask for a PatchMon import now |
| `/security-centre/hosts/{id}/map` | POST | Administrator with both modules | Link a host to an asset |
| `/security-centre/hosts/{id}/retire`, `…/reinstate` | POST | Administrator with the module | Retire a host, or make it active again |
| `/security-centre/hosts/{id}/delete` | GET, POST | Administrator with the module | Confirm, then delete a retired host and its evidence |
| `/security-centre/deleted-hosts/{id}/allow` | POST | Administrator with the module | Let a deleted host be imported again |
| `/system/site-administration/security-centre` | GET, POST | Administrator | Integrations, activation, permissions, schedule and retention |
| `…/security-centre/test`, `…/sources/{id}/enabled`, `…/sources/{id}/remove` | POST | Administrator | Test, enable or remove an integration |
| `…/security-centre/intelligence` | POST | Administrator | Turn intelligence on or off; save sources, schedule and CVE scope |
| `…/security-centre/intelligence/{source}/update` | POST | Administrator | Update one public source now |
| `…/security-centre/intelligence/remove-data` | POST | Administrator | Remove downloaded data while intelligence is off; needs explicit confirmation |
| `…/security-centre/intelligence/status` | GET | Administrator | Source progress as JSON |

## Workflows

**Connect PatchMon.** An administrator adds the server address and an API
credential, tests it, and enables the integration. The credential is encrypted
and never shown again. Kaya then imports hosts and packages on the chosen
schedule, in the background, under a lease so only one import runs at a time.

**Patch compliance.** Each import records every host's update counts as PatchMon
reports them. Failed imports are kept as failures, without replacing the last
good evidence. Data older than the retention setting (90 days by default) is
deleted. A host's package list is stored again only when it changes.

**Host retirement and deletion.** A host is identified only by its integration and
PatchMon host ID, never by hostname or IP address. Retiring sets `retired_at`; queries
for current figures leave those hosts out, and the totals on each CVE are worked out
again at once. Matching leaves a retired host's results as they were and works them out
when it is reinstated (see
[Interrupted matching](vulnerability-intelligence.md#interrupted-matching)). Deleting removes the host row, and the database
removes its imports, package lists, inventory subject and findings with it. Package
versions shared with other hosts stay until matching finds that none uses them. An
entry in `security_centre_deleted_hosts` makes imports skip the host.

Every change takes the configuration lock. An import takes the same lock before it
saves, and only then reads which hosts are retired or deleted, so an import already
under way can't undo a change. Deleting is refused while matching runs, and holds
matching's row until it is saved, so a run can't start in between. The change and its
audit entry are saved together. PatchMon is only read: Kaya doesn't ask it for a
retired or deleted host's packages, but compares the check-in time in the host list to
notice that one is reporting again. That is audited once
(`security_centre_host_reporting_again`).

**Vulnerability intelligence.** Off until an administrator turns it on. Kaya then
downloads public data (CVE List, CISA known exploited list, and Ubuntu or Debian
advisories for the releases in the inventory) and compares each host's packages
with it, inside Kaya. Nothing about the hosts is sent anywhere. It works without
PatchMon for browsing CVEs. Results are Affected, Potentially affected,
Remediated, Not affected or Not enough evidence, with fix availability shown
separately. Known exploited means exploited somewhere, not evidence of an attack
on these hosts. Missing scores show as Not scored.

**Turning off and removing data.** Turning intelligence off stops updates and
hides the results, keeping the data. An administrator can then remove the
downloaded data, after confirming. Settings, hosts and the history of every
result are kept, and turning it on again downloads everything again.

**Restore.** Kaya records which PostgreSQL database it last ran in (the cluster
identifier and the database's OID). At startup, and before each PatchMon and
intelligence cycle, it compares them with the database it is connected to. The
restore fence runs before any background work when they differ (a restore into a
newly created database, or a copy on another server), when nothing was recorded
yet and Security Centre is configured (once, on the first start after upgrading,
or after restoring an older backup), or when a restore procedure ran
`python -m app.db.cli --require-security-centre-revalidation`. Every supported
restore procedure runs that command, because the identity can't show SQLite file
restores, restores over the same database or physical recovery. The fence
discards restored leases and queued work, marks every source as needing
validation (stored credentials stay encrypted) and, unless the module was
disabled, sets **Needs revalidation**, so an administrator must test each
integration and activate Security Centre again. It is audited
(`security_centre_restore_fence`, with the reason). A fresh installation is never
fenced, and restarts, PostgreSQL patch upgrades and failover to the same database
change nothing. If the check can't run, Security Centre's background work waits
and the rest of Kaya carries on. See
[Deployment](../deployment.md#postgresql-backups-and-restore).

At the same point Kaya checks whether any feed claims to be ready while its data
is missing, as after restoring a PostgreSQL backup made by the backup worker,
which leaves public data out. Such feeds stop claiming to be ready at once, even
while Security Centre is paused, so no page treats missing data as "nothing
found". Once Security Centre is active again, the data is downloaded again and
existing results are kept unchanged until hosts are checked again.

## Data

| Table | Holds | Replaceable from public sources |
|---|---|---|
| `security_centre_configurations` | Lifecycle, schedule, retention, intelligence choices, and the database it last ran in | No |
| `security_centre_sources` | Integrations, with the encrypted credential | No |
| `security_centre_sync_states` | Import leases, progress and retry timing | No |
| `security_centre_patchmon_hosts` | Hosts, with any asset mapping, and when they were retired | No |
| `security_centre_deleted_hosts` | Name and PatchMon ID of each deleted host, so that imports skip it | No |
| `security_centre_patchmon_snapshots` | Each import, complete or failed | No |
| `security_centre_patchmon_host_imports` | Each host in each import, with counts | No |
| `security_centre_patchmon_packages` | Package lists, stored once per change | No |
| `security_intelligence_feeds` | Each public source's settings and state | No (settings) |
| `security_inventory_subjects` | Hosts as checked for vulnerabilities | Worked out again |
| `security_findings` | Each result, with when it was first seen and resolved | No (history) |
| `security_vulnerabilities`, `security_vulnerability_aliases`, `security_advisories`, `security_vendor_notices`, `security_package_sources`, `security_packages`, `security_subject_packages`, `security_package_matches` | Public data and results worked out from it | Yes; their rows are left out of PostgreSQL backups |

## Limits

- PatchMon is the only inventory source. Its agent doesn't report package state,
  repository, architecture, the running kernel or Ubuntu Pro status.
- Vulnerabilities are checked for Ubuntu 22.04, 24.04, 26.04 and 26.10 and Debian
  12 and 13 distribution packages only.
- Assets are never merged automatically by hostname or IP address.
- The Debian Security Tracker's data licence is unconfirmed.
- Not tested against a real PatchMon server or on low-power hardware.

## Future dependencies

**Graylog and network incident investigation.** A separate addendum, the Graylog
and Network Incident Investigation Requirements, is a design dependency for a
later phase. Nothing from it is built: there is no Graylog connection, firewall
log parser, anomaly detection or incident management.

The current design leaves room for it:

- Hosts are held as inventory subjects, separate from the provider that reported
  them (`security_inventory_subjects`, with the PatchMon host linked by id). A new
  provider adds subjects; it doesn't change the existing ones.
- Findings record which detector produced them and an external id, so results
  from another source can sit beside Kaya's own without being mixed up.
- Subjects reach Kaya assets only through an explicit mapping. Events from logs
  can be correlated with assets the same way, and nothing is merged by hostname or
  IP address.
- "Known exploited" stays separate from evidence of an attack on the user's own
  systems. Events from logs would be that evidence, held in their own tables.
- Nothing in Phase 1C stores events, so normalised events, evidence links and
  investigations can be added as new tables without changing existing ones.
