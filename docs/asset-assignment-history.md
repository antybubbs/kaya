# Network assignment history and its purge

Technical reference. For everyday use, see
[Network assignment history](guides/asset-manager.md#network-assignment-history) in the Asset
Manager guide.

## Which table

`asset_network_assignments` is the only table that the purge deletes from. It holds both kinds of
row, and the schema tells them apart:

| Row | `ended_at` |
| --- | --- |
| Current assignment | Empty |
| History (stale) | The time the assignment ended |

`dhcp_lease_history` and the `dns_*` tables hold Pi-hole data and have their own retention in DNS
Manager. `asset_identity_evidence` holds asset identity. The purge reads some of these tables but
never changes them.

## What is removed

A row is removed if **all** of these are true:

- it is confirmed, and it ended before `now - retention days`. Its start date doesn't matter
- Kaya created it from DHCP or discovery: `provenance` is `dhcp_reconciliation` or
  `discovered_device_adoption`, and it has no Network Traffic source
- it isn't linked to a managed IP record
- none of the rules below keeps it.

## What is kept, and why

The result counts every row that stays once, under the first reason in this table that fits.

| Result | Rows | Why |
| --- | --- | --- |
| Manual, static or managed IP record | Static, manual, traffic-context and pending rows, and rows linked to a managed IP record | An administrator made or must review them |
| Current or latest assignment of an asset | Rows that haven't ended. If an asset has none, its latest one | They show where the asset is, or was last |
| Ended too recently to remove | Rows inside the retention period | |
| Needed for an active DHCP lease | The latest row of each active lease, and an asset's latest row for an address whose active lease began before that row ended | Reconciliation reads them so that it never dates a new assignment back over an earlier one |
| Needed to recognise a device | The latest row of each lease without a MAC address. Also one row for each MAC address or DHCP client ID that has no confirmed identity evidence | Discovery and reconciliation have no other way to find the asset |
| Set up for Network Traffic device tracking | Rows that a tracking table refers to | A safeguard. See below |
| In use during the purge | Rows that another transaction was using (PostgreSQL) | The next purge checks them again |

An address's last row isn't a reason to keep it. Nor is stored Network Traffic usage.

After a purge, an old lease in DNS Manager's lease history no longer shows its asset.

## Network Traffic usage

`traffic_endpoint_aggregates` stores usage by IP address, without an asset. Reports find the asset
from the assignment that covered that time. So that usage doesn't need the assignment, the purge
first copies the asset, address, VLAN and times to `traffic_address_owners`, in the same
transaction. It does this only for rows with stored usage.

- Device Usage and the asset's page read both tables by the same rules. Their figures and asset
  names are the same before and after a purge.
- These records belong to Network Traffic. They aren't assignments, don't appear in Asset Manager
  and play no part in identity or reconciliation.
- Network Traffic's own retention removes them once no usage that old is left.
- The purge never changes or deletes usage.

Optional device tracking is separate. Its tables refer to an assignment with foreign keys that
cascade, so deleting the assignment would delete usage. Tracking needs an assignment with a traffic
source, and the rows that the purge can remove never have one. The purge still checks, and keeps
any such row.

## How it runs

- `app/services/asset_assignment_purge.py` holds the one purge that both **Purge now** and the
  daily run use.
- The hourly retention loop in `app/main.py` calls it. The first check is an hour after Kaya
  starts, never during startup. It purges if the switch is on, Asset Manager is enabled and the
  last daily run started at least 24 hours ago.
- Everything happens in one transaction: finding rows, deleting them, storing the result and
  writing the audit event. If any part fails, nothing is removed. A failed daily run waits for the
  next day.
- Only one purge runs at a time. PostgreSQL uses a transaction advisory lock and skips rows that
  another transaction is using. SQLite takes its writer lock first.
- Migration `20270102_01` adds the empty table `traffic_address_owners`. It changes no existing
  data. Downgrading removes that table: usage stays, but usage from purged assignments no longer
  shows its asset.
- The settings are `asset_assignment_purge_enabled` and
  `asset_assignment_purge_days` in `remote_manager_settings`. Kaya also stores the last result and
  the time of the last daily run there. If the stored period is damaged, Kaya uses 30 days.

## Permissions and audit

`POST /system/site-administration/purge-network-assignments` and the settings need an administrator
with access to Asset Manager, and a CSRF token. The period must be 7, 15 or 30.

| Audit event | When |
| --- | --- |
| `purge` on `asset_network_assignment` | Every manual purge, and each daily run that removed something |
| `purge_failed` on `asset_network_assignment` | Any purge that failed |
| `update` on `asset_assignment_purge_settings` | The switch or the period changed |

A purge event records the administrator (none for a daily run), the time, the period, the number
removed, the number kept for each reason, and whether it was `manual` or `scheduled`. There is no event for each row.
Every completed run is also written to the log as `asset_manager.assignment_purge.completed`.
