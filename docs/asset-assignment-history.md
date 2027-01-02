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

A row is removed only if **all** of these are true:

- it is confirmed, and it ended before `now - retention days`. Its start date doesn't matter
- Kaya created it from DHCP or discovery: `provenance` is `dhcp_reconciliation` or
  `discovered_device_adoption`
- none of the rules below keeps it.

## What is kept, and why

An old date alone doesn't make a row safe to delete, because other parts of Kaya read closed rows.

| Kept | Why |
| --- | --- |
| Rows that haven't ended | They are current |
| Static, manual, traffic-context and pending rows | An administrator made or must review them |
| Rows linked to a managed IP record | They tie the asset to VLAN/IP Manager |
| The latest row of each asset, of each address in its VLAN, and of each MAC address or DHCP client ID of an asset | They show the last known state. Reconciliation can also find an asset by its earlier lease |
| Rows that start and end at the same moment | Markers that remember which asset a lease was adopted into |
| Rows whose lease has no MAC address | Discovery recognises these devices only by this link |
| Rows that an active lease for the same address reaches back over | Otherwise a new assignment could be dated back over them |
| Rows used by Network Traffic device tracking | Its foreign keys cascade, so its data would be deleted too |
| Rows whose address and time overlap stored Network Traffic usage | Reports credit that usage to the asset through the row |

The last rule follows Network Traffic's own retention. If Network Traffic covers an address, its
history can stay for as long as daily usage is stored, which is 365 days by default.

Discovery and DHCP reconciliation need none of the removed rows, and they add new history as usual.
After a purge, an old lease in DNS Manager's lease history no longer shows its asset.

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
- No schema change is needed. The settings are `asset_assignment_purge_enabled` and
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
removed and kept, and whether it was `manual` or `scheduled`. There is no event for each row.
Every completed run is also written to the log as `asset_manager.assignment_purge.completed`.
