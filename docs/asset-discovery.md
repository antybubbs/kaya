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
