# Network Traffic

Network Traffic contains two independent collection paths.

## WAN bandwidth monitoring

Configure an SNMPv3 source under **Monitoring → Network Traffic → Sources**,
test the credentials, discover interfaces and select the WAN interface. Kaya
then stores counter-derived bandwidth history. SNMP credentials are write-only
and are never shown in this guide or returned to the browser.

## Device usage attribution

Configure a NetFlow v9 or Cisco NSEL source and an exact exporter IP allowlist.
The Flow Collector listens on the configured UDP port (2055 by default),
decodes authorised exports and attributes observed usage to eligible local
networks and managed addresses. It is not an authoritative replacement for
WAN interface counters.

WAN monitoring and device usage can operate independently or together. A
configured source awaiting packets is different from an unconfigured source;
use the source health and collector diagnostics to distinguish them.

## Troubleshooting

For SNMP, check reachability, SNMPv3 security settings and the selected
interface. For flows, check the exporter destination, UDP port, exact source
allowlist and collector health. Do not expose the collector or credentials
more broadly than required.

See the [WAN and flow implementation notes](../network-traffic-monitoring.md)
and the [Flow Collector checklist](../network-traffic-flow-collector.md).
