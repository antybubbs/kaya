# Asset Manager

Asset Manager is Kaya's inventory for equipment, ownership, locations,
warranties and lifecycle records. It can also review discovered devices before
they become managed assets.

## Getting started

1. Create an asset manually, or open **Discovered Devices** to review an
   observed candidate.
2. Set a useful name, category and ownership/location metadata.
3. Save the record and use its detail page for history, attachments and linked
   network information.

## Discovered devices

**Discovered Devices** brings together what other parts of Kaya have seen. You can use any of these,
all of them or none:

| Source | What you can do here |
| --- | --- |
| **Pi-hole** (DNS clients and DHCP leases) | Review a device. An administrator can adopt it |
| **Network Traffic** | Review an address. An administrator can adopt it after an extra confirmation |
| **Network Scan** | Review an address only. It can't be adopted |
| **None of them** | Add assets yourself. Nothing has to be discovered first |

Only adopt discovered devices after checking their identity. If a device has no MAC
address or DHCP client identifier, an administrator can still adopt it by ticking
**Continue without a stable hardware identifier**. Check the suggested assets first, so
that you don't create a duplicate. See
[Adopting without a hardware identifier](../asset-discovery.md#adopting-without-a-hardware-identifier). Asset Manager
does not turn observations into authoritative inventory automatically.

The review page also shows the **Managed IP record** that adoption would link. If the same
address exists in several VLANs, DHCP ranges in different VLANs overlap, or DHCP places
the device in a different VLAN, no record is linked and the page says why. You can still adopt
the device. See [Matching a managed IP record](../asset-discovery.md#matching-a-managed-ip-record).

If the managed IP record lists a **different MAC address** from the device, the page shows both and
links no record. The record may describe a device that used the address before. You can still adopt
the device. If the record is out of date, correct it in VLAN/IP Manager and open the review again.
Kaya links them only if an administrator had already confirmed both MAC addresses for the same
asset, such as a server with two network cards. The page then says so. See
[When the MAC addresses differ](../asset-discovery.md#when-the-mac-addresses-differ).

### Network Scan results

A [network scan](vlan-ip-manager.md#network-scan) shows that an address is active, not which device
uses it. So you can review its results here but not adopt them. Select **Review** to:

- open the managed IP record, or create one
- see assets that use the same name or address, as a hint
- add an asset yourself, if you know which device it is
- open Network Scan, for example to dismiss the result.

**No reply** and **Stale** results aren't new devices, and they don't mean that an address is free.
You see these results only if you can also open VLAN/IP Manager. See
[Network Scan results](../asset-discovery.md#network-scan-results).

### Check earlier links

To check links made by earlier versions, an administrator can run an audit in
**Data Integrity** and look for **Asset may be linked to the wrong VLAN** and **Asset may not match
its managed IP record**. Both only report. To correct a link, close it on the asset's page.

## Network assignment history

An asset's page lists its **Current and historical network assignments**: the addresses it uses now
and those it used before. Each time DHCP gives a device another address, the earlier one becomes
history. An assignment is **stale** once it has ended. An administrator can have Kaya remove old
ones.

1. Open **System Settings → Site Administration → Module Settings → Asset Manager**.
2. Under **Network Assignment History**, choose **7 days**, **15 days** or **30 days**.
3. Turn on **Enable automatic purge** and select **Save settings**.

It is off by default. When it is on, Kaya checks every hour and purges once a day. To stop it, turn
the switch off and save. Kaya keeps the period you chose.

The days count from when an assignment **ended**. With 7 days, an address that a laptop stopped
using 8 days ago can go, and one it stopped using yesterday stays.

**Purge now** works even while the automatic purge is off. It uses the period shown in the list,
asks you to confirm, and then says how many records it removed. A purge can't be undone.

**A purge never removes:**

- current assignments, or the latest known one for an asset or address
- assignments you made yourself, and those linked to a managed IP record
- assets, managed IP records, Pi-hole data, scan results or audit logs
- Network Traffic usage. It still shows which asset it belongs to
- the few older records that Kaya needs for an active DHCP lease, or to recognise a device that
  has no MAC address.

The card shows the last purge, how many assignments it removed, and how many it kept for each
reason. **Audit Logs** records who started a manual purge, the
period and the number removed. Daily runs are recorded there when they remove something or fail. For
every rule, see [Network assignment history and its purge](../asset-assignment-history.md).

## Permissions and verification

Viewing follows module access. Administrators and editors can create or edit
assets; read-only users can review them. A saved asset appears in the overview
and can be opened from the asset list.
