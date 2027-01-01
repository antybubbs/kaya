# Integrations

Kaya integrations are configured per capability so that an unavailable provider
does not make unrelated modules appear healthy. Use the module guide for the
provider you are enabling, then verify its health or last-seen status before
depending on the data in dashboards and automation.

Integrations are optional. You can manage networks, addresses and devices in Kaya without any of
them. See [Three ways to start](vlan-ip-manager.md#three-ways-to-start).

## Recommended setup

1. Confirm the provider is reachable from the Kaya deployment network.
2. Configure only the credentials, endpoint and scope required by that provider.
3. Save the settings and use the module's health or test action.
4. Confirm the resulting data is attributed to the expected site, device or
   account before enabling automation.

Provider-specific operational guidance is maintained in the [DNS Manager](dns-manager.md),
[Network Traffic](network-traffic.md), [Remote Manager](remote-manager.md),
[Backup and Restore](backup-and-restore.md), and [High Availability](high-availability.mdx)
guides. Do not treat the presence of a container or a saved credential as proof
that an integration is available.
