# DNS Manager

DNS Manager connects Kaya to a supported DNS provider, collects provider
status, clients, query history, blocklist insights and DHCP information where
the provider supports them.

DNS Manager is optional. Without Pi-hole you can still find active addresses with
[Network Scan](vlan-ip-manager.md#network-scan), or manage addresses yourself. Pi-hole adds what a
scan can't see: MAC addresses, DHCP leases and DNS history.

## Getting started

1. An administrator enables DNS Manager in Site Administration.
2. Add and validate a supported provider connection.
3. Run or wait for the first collection pass.
4. Review provider status and the last successful collection time before
   relying on client or query views.

Provider credentials remain in the protected settings path. A configured
provider that is unreachable is an operational failure, not an unconfigured
module.
