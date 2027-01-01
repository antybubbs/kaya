# Networking Modules

**Kaya version:** `dev`  
**Documentation version:** `dev`

This page covers VLAN/IP Manager and Domain Manager. Uptime is a Monitoring module; DNS Manager has its own page.

## VLAN/IP Manager

Purpose: track IP addresses, VLAN context, assignment details, monitoring, and remote access linkage.

Routes:

- `/networking/vlan-ip-manager`
- `/networking/vlan-ip-manager/network-scan`: results, `/status`, `/start`, `/schedule`, `/observations` and `/{id}/cancel`

Models:

- `VLAN`
- `IPAddress`
- `DHCPRange`
- `NetworkScan`, `NetworkScanObservation`, `NetworkScanSchedule`: observations and their schedule only, see [ADR-0007](../../Kaya_Engineering_Standards/adr/ADR-0007-native-network-scan.md)
- `DHCPLeaseHistory`
- `NetworkMonitor`
- `RemoteAccess`
- `CustomField`
- `CustomFieldValue`
- `ManagedListItem`
- `ComputeWorkload`

Workflows:

- List/search/filter IP records by VLAN, then Category.
- Create/edit IP address records.
- Bulk update VLAN, Category, and assignment type.
- Configure VLANs and multiple DHCP ranges under Site Administration → Module Settings → VLAN/IP Manager; manage Categories from the VLAN/IP Manager navigation bar.
- Review current and historical DHCP leases independently of provider availability.
- Attribute retained DNS traffic to the client IP and lease interval observed at query time.
- Ping an address.
- Scan an authorised VLAN for addresses that answer. See the [guide](../guides/vlan-ip-manager.md#network-scan).
- Configure monitoring from the IP form.
- Configure remote access from the IP form.
- Link compute workloads by discovered IP metadata.

Permissions:

- Read requires authenticated user.
- Write requires editor.
- Ping requires authenticated user.
- Starting, cancelling or scheduling a network scan, and its settings, require administrator. Dismissing and restoring results requires editor. Deleting them requires administrator. Seeing them requires module access.

Risks:

- Database uniqueness and form validation are per VLAN/address.
- Legacy placeholder rows created for every DHCP-pool address are not deleted automatically; administrators should review and retire them after configuring ranges.
- Ping depends on OS/container network capability.
- A scan runs in the application process. It uses a database connection that can write only to the three scan tables, and holds none while it probes.

## Uptime

Purpose: monitor availability, latency, packet loss and outages for IP-backed services. Uptime is the user-facing name; internal routes and identifiers retain `ip-wan-monitor` for compatibility.

Routes:

- `/networking/ip-wan-monitor`
- Refresh/card endpoints for live updates

Models:

- `NetworkMonitor`
- `NetworkMonitorCheck`
- `NetworkMonitorEvent`
- `NetworkMonitorOutage`
- `NetworkMonitorStatistic`
- `IPAddress`

Workflows:

- Display stable live status cards and five-minute rolling charts from retained observations.
- Calculate central threshold-driven health, recovery and incident state.
- Search and paginate raw checks, inspect retained analytics and export bounded CSV history.
- Temporarily select an audited backend dashboard collection rate.
- Run manual checks and pause/resume monitors.
- Background collection runs due checks with per-monitor overlap protection and tiered retention.

Permissions:

- Read requires authenticated user.
- Manual checks, pause/resume, per-monitor settings and dashboard rate overrides require editor access and CSRF.
- Site-wide defaults require administrator access plus the Network Monitor module allocation.

Dependencies:

- ICMP ping subprocesses.
- Docker `NET_RAW` capability.

Risks:

- Background monitoring runs in the web process.
- Multi-instance deployment could duplicate polling.

## Domain Manager

Purpose: track domain registrations, expiry, nameservers, DNS data, and lookup history.

Routes:

- `/networking/domain-manager`

Models:

- `DomainRecord`
- `DomainRecordHistory`
- `RemoteManagerSetting`

Workflows:

- Create/edit/delete domain records.
- Manual lookup.
- Background polling.
- Store lookup deltas in history.
- Store registrar, DNS provider, expiry, nameservers, DNS records, and lookup errors.

Permissions:

- Read requires authenticated user.
- Changes require editor.

Dependencies:

- Poll cadence setting.
- RDAP/WHOIS/DNS lookups.

Risks:

- External lookup reliability varies by registrar/TLD.
- Background polling runs in the app process.
