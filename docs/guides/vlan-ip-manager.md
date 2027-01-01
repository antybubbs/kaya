# VLAN/IP Manager

VLAN/IP Manager stores managed networks, VLANs, IP allocations, DHCP ranges
and device assignments. Other modules use these records as the authoritative
place to link monitoring and observed identity.

## Getting started

1. Create a VLAN or network scope where appropriate.
2. Add the first managed IP address and choose its assignment type.
3. Review observed DNS clients and DHCP leases separately; observations do
   not silently become managed records.
4. Open an IP record to enable Uptime, traffic attribution or remote access.

If you use the same addresses in more than one VLAN, give each DHCP range its VLAN. Kaya
uses it to link a discovered device to the right record. See
[Matching a managed IP record](../asset-discovery.md#matching-a-managed-ip-record).

## Delete a VLAN

You can't delete a VLAN while IP records, DHCP ranges or Network Traffic mappings use it. Kaya
tells you what to move or remove first. Changes to VLANs are recorded in the audit log with their
old and new values.

## Permissions

Editors and administrators can change managed records. Verify the address,
network and ownership before enabling dependent monitoring.
