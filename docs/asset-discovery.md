# Asset Manager discovered devices

Asset Manager's **Discovered Devices** view is a bounded, read-only composition of
retained DNS clients, DHCP lease observations and Network Traffic discovery
observations. The source modules remain the owners of their records; no duplicate
discovery table is created.

DNS and DHCP observations are grouped only when the DHCP record already references
the same retained DNS client. Network Traffic observations remain exporter- and
endpoint-role-scoped review candidates. Hostnames and IP addresses alone never merge
or confirm devices.

Administrators can review a candidate and explicitly adopt it into an existing
Hardware Asset or create one new asset. Adoption writes reviewed identity evidence and
at most the current observed managed-IP assignment in one transaction, and records a
redacted audit event. Conflicts abort the transaction. Adoption never causes historical
traffic reattribution or monitoring opt-in.

Network Scan results are also listed, for [review only](#network-scan-results).

## Matching a managed IP record

VLAN/IP Manager is the authority on managed addresses. The same address can exist in
several VLANs, so Kaya matches a DNS or DHCP discovery by address **and** VLAN:

| Managed records for the address | VLAN from DHCP | Result |
|---|---|---|
| One in the same VLAN | Known | Linked |
| One without a VLAN, and none in the DHCP VLAN | Known | Linked |
| Only in other VLANs | Known | Not linked: VLANs differ |
| Exactly one | Unknown | Linked |
| Several | Unknown | Ambiguous, not linked |
| Any, even only one | DHCP ranges of several VLANs contain the address | Ambiguous, not linked |

- **Where the VLAN comes from:** the DHCP range recorded with the device's current lease.
  It counts only while that range still contains the address. With no such range, or one
  without a VLAN, the VLAN is unknown.
- **Overlapping DHCP ranges:** if ranges in different VLANs contain the address, DHCP
  contradicts itself. That isn't the same as unknown: even a single managed record isn't
  linked. The exception is a Static record with the device's MAC address in one of those VLANs.
- **Static records:** if several records could match and exactly one is a Static record
  with the device's MAC address, that one is used. A Static record in a different VLAN from
  a known DHCP VLAN isn't linked.
- **Different MAC addresses:** if the device and the one matching record both have a MAC
  address and they differ, the record isn't linked. See
  [When the MAC addresses differ](#when-the-mac-addresses-differ).
- **Addresses** are compared in normalised form, so different spellings of one IPv6 address
  match.
- **Not linked** never blocks adoption. The asset can still be created or chosen, and the
  managed record is left unchanged.
- **Already assigned:** an address held by another asset in the same VLAN, or in an unknown
  one, is never taken over. The same address in a different known VLAN isn't a conflict.

The list, the review page and the adoption use the same decision
(`match_managed_ip` in `app/services/asset_discovery.py`). Adoption decides again with the
records locked. If the answer differs from the one on the review page, nothing is saved
and the page shows the current details. If another change is in progress, Kaya asks the
administrator to try again.

Matching decides only which managed record is linked. A MAC address or other confirmed
evidence still decides which asset a device is.

### When the MAC addresses differ

After an address is reused, its managed record may still describe the previous device. So Kaya
compares MAC addresses, whatever their format, before it links a Static or Dynamic record:

| Device and managed record | Result |
|---|---|
| Same MAC address | Linked |
| Either has no readable MAC address | Linked as in the table above. A MAC address is never required |
| Different MAC addresses | Not linked. The review page shows both |
| Different, but both already confirmed for one asset | Linked, as two network interfaces of that asset |

The last row needs evidence that an administrator confirmed **before** this review. Choosing an
asset on the review page isn't enough, even if that asset owns the record's MAC address. Kaya also
doesn't link if:

- either MAC address is confirmed for another asset, revoked, marked as a conflict or only suggested
- the device's DHCP client identifier is confirmed for a different asset
- DHCP contradicts the record's VLAN.

An asset gets a second MAC address when an administrator adopts that interface's own discovery
into it. Kaya doesn't add the record's MAC address to an asset by itself.

Kaya never changes the managed record. If it is out of date, correct it in VLAN/IP Manager, then
review the device again. The adoption compares everything again with the record and the confirmed
MAC addresses locked, and stops if anything differs from the review page.

### Links made by earlier versions

Earlier versions matched by address alone, so an asset may be linked to another VLAN's
record. **Data Integrity** reports these as **Asset may be linked to the wrong VLAN**, with
the reason, the managed records and any DHCP evidence. It can't tell whether an old link is
wrong, and it offers no repair. Ignore the finding if the link is right.

Earlier versions also didn't compare MAC addresses. **Asset may not match its managed IP record**
lists current links where the Static or Dynamic record:

- lists a MAC address that is confirmed for another asset, or isn't confirmed for this one, or
- has moved to another address since, for example because Pi-hole updated a Dynamic record.

It shows both sides, the asset that owns the record's MAC address and the active DHCP leases. A
second interface that is confirmed for the asset isn't reported, and neither are closed links or old
leases. A managed static link whose record changed is still reported as **Assignment no longer
matches its origin**. None of these checks changes anything.

## Network Scan results

A scan shows that an address replied. It can't show which device replied, so a result is never
identity evidence. Asset Manager lists the results that Network Scan already keeps, and stores
no copy of them. See [ADR-0007](../Kaya_Engineering_Standards/adr/ADR-0007-native-network-scan.md).

- **Separate rows:** each result has its own row with the source **Network Scan**, after the devices
  from other sources. It is never merged with a DNS, DHCP or Network Traffic observation, even for the same
  address or name.
- **Review only:** a result has no MAC address, lease or asset, and the server refuses to adopt it.
  **Continue without a stable hardware identifier** doesn't apply, because that confirms a device that a
  source reported. To record the device, add an asset yourself.
- **Managed records** are compared by VLAN and address, exactly as on the Network Scan page. A result
  never changes or links one.
- **Assets** with the same name, or the same address in that network, are shown as hints only.
- **Access:** results appear only for people who can open VLAN/IP Manager. For anyone else, they aren't
  listed, and opening one directly gives "not found".

| State | Meaning |
|---|---|
| Review | Replied at its last check, within 7 days, and has no managed record in that VLAN |
| Managed IP | The same, with a managed record in that VLAN |
| No reply | Didn't reply at its last check |
| Stale | Last seen more than 7 days ago, whether or not Kaya has checked it since |
| Dismissed | Dismissed in Network Scan, which is also where it can be put back. Listed only with the **Dismissed** filter |

The list shows at most the 5,000 most recently seen results that match the filters, and says how many it
leaves out. The **No reply or stale** filter shows both states. Filters are applied first, so searching for an address also finds older results.

## Adopting without a hardware identifier

A MAC address or DHCP client identifier is the evidence Kaya matches devices by. Some
records have neither, such as a Pi-hole client known only by its address, or a Network
Traffic observation. An administrator can still adopt one:

- The review page shows a warning, and lists existing assets with the same name or
  address so that the administrator can choose one instead of creating a duplicate. Those
  are hints: Kaya never selects or merges an asset because of them.
- The administrator must tick **Continue without a stable hardware identifier**. The
  server refuses the adoption without it. Other roles can read the page but not adopt.
- The asset's MAC address stays empty. Kaya never invents one. Everything the source
  reported is kept as evidence, and the asset can be edited as usual.
- The source record itself is linked to the asset, so opening it again shows that asset
  instead of offering to create another. A DHCP lease is linked through its network
  assignment. An existing asset's own details and static assignments aren't overwritten.
- If the same source record later reports a MAC address, Kaya proposes adding it to the
  asset. An administrator must review and confirm it.
- The audit log records who confirmed, the record, whether an asset was created or
  linked, that the identifier was missing, the source and provider, and when.

Later records for the same device can't be matched reliably without an identifier, so
they may appear as new discoveries for review.

Confirmed DNS relationships are shown as Asset Profile links only when the
administrator-reviewed identity evidence still exists. Users with DNS access but
without Asset Manager access retain the specialist DNS experience and do not receive
asset metadata. DNS dismissals use the existing source-owned ignored state; DHCP-only
observations do not gain new persistent dismissal storage.
