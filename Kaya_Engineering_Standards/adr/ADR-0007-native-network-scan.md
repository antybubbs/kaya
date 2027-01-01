# ADR-0007: Native Network Scan and standalone discovery

**Status:** Accepted
**Date:** 2027-01-01
**Decision owners:** Kaya maintainers

## Context

Kaya could see devices on a network only through Pi-hole. Someone without Pi-hole had to type
in every address. Kaya must work without any third-party service, and VLAN/IP Manager must stay
the authority on IP addresses.

Kaya runs in an ordinary Docker container without host networking or extra privileges. From
there it can reach devices through the router, but it can't see their MAC addresses.

## Decision

- **Kaya probes addresses itself.** It sends two ICMP echo requests at most, through an
  unprivileged socket. For addresses that don't answer, it opens and at once closes a TCP
  connection on ports 22, 80, 443 and 445. It sends no data, tries no sign-in and reads no banner.
- **Only authorised networks.** An administrator turns scanning on for each VLAN. It is off by
  default. The subnet must be private IPv4, must not overlap another VLAN, and must not overlap a
  network that Kaya's own container is attached to. If Kaya can't read its own networks, it
  refuses to scan.
- **Bounded work.** One scan at a time, 1,024 addresses at most, 100 pings each second and 64
  TCP connections at once. A larger subnet needs an explicit range. Kaya never shortens one silently.
  It keeps at most 20 scans and 4,096 addresses for each VLAN.
- **Observations are separate from managed records.** They have their own table. The scan uses a
  database connection that refuses to write to any table except `network_scans` and
  `network_scan_observations`. Records are created only by a person, through the ordinary form.
- **No identity claims.** An observation says that an address replied. It isn't used to identify,
  link or adopt a device, and no reply never means that an address is free.
- **Scope is checked again** about every two seconds while scanning, and under a lock before saving. If
  the VLAN changed, nothing is saved. Changing a subnet turns scanning off and removes its
  observations.
- **No database connection is held while probing.** The scan runs in the existing application
  process, like Kaya's other background work.
- **Host name lookup is off by default,** because it can tell an upstream DNS provider which
  private addresses are in use. It uses the container's own DNS server and changes no DNS settings.

## Alternatives not chosen

- **Host networking, `NET_ADMIN` or a scanning agent** would show MAC addresses on the local
  network only. That gain doesn't justify more privileges or another service.
- **nmap** adds a dependency and many abilities that Kaya must not offer.
- **The flow discovery tables** describe traffic that an exporter reported. Filling them from a
  scan would mix two kinds of evidence.

## Consequences

- A new installation can find active addresses without Pi-hole. Pi-hole still adds MAC
  addresses, leases and host names, and its automation is unchanged.
- Results depend on routing and firewalls. A firewall can hide a device, or answer for it.
- Later phases must keep the write restriction, and must keep scan results review-only in Asset
  Manager while there is no stable identity evidence.

## Security and privacy impact

This adds outbound traffic to private networks that an administrator chooses. The limits above
prevent its use as a general port scanner. Starting and cancelling a scan, and changing its
settings, are audited with the administrator and scope. Results show which private addresses are
active, and are visible only to people with VLAN/IP Manager access. Host names from the network are
untrusted: only ordinary host name characters are kept, and they are escaped when shown.

## Compatibility and migration

Migration `20270101_01` adds one column to `vlans` and two tables. It changes no existing record
and turns scanning on for no VLAN. `docker-compose.yml` and the container's privileges don't change.

## References

- `app/services/network_scan.py`, `app/services/network_scan_probe.py`, `app/routers/network_scan.py`
- [VLAN/IP Manager guide](../../docs/guides/vlan-ip-manager.md#network-scan)
- [Module architecture: data ownership](../architecture/MODULE_ARCHITECTURE.md#data-ownership)
