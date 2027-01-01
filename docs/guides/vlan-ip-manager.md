# VLAN/IP Manager

VLAN/IP Manager stores managed networks, VLANs, IP allocations, DHCP ranges
and device assignments. Other modules use these records as the authoritative
place to link monitoring and observed identity.

## Three ways to start

Each of these works alone, and you can combine them.

| | What you need | What it shows | What it can't show |
| --- | --- | --- | --- |
| **Network Scan** | A VLAN with its subnet | Addresses that answer, and how fast. Host names if you turn them on | MAC addresses, manufacturers, or which device answered |
| **Pi-hole integration** | [A running Pi-hole](dns-manager.md) | Host names, MAC addresses and DHCP leases | Devices that don't use Pi-hole |
| **Manual management** | Nothing | Exactly what you enter | Anything you haven't entered |

Your managed records are always the authority. Network Scan never changes them.

## Getting started

1. Create a VLAN or network scope where appropriate.
2. Add the first managed IP address and choose its assignment type.
3. Review observed DNS clients and DHCP leases separately; observations do
   not silently become managed records.
4. Open an IP record to enable Uptime, traffic attribution or remote access.

If you use the same addresses in more than one VLAN, give each DHCP range its VLAN. Kaya
uses it to link a discovered device to the right record. See
[Matching a managed IP record](../asset-discovery.md#matching-a-managed-ip-record).

A MAC address on a record is optional. If you enter one, keep it up to date when another device
takes over the address. Asset Manager won't link a discovered device to a record that lists a
different MAC address, and it never changes the record. See
[When the MAC addresses differ](../asset-discovery.md#when-the-mac-addresses-differ).

## Network Scan

Network Scan checks which addresses in a VLAN are answering.

> **Only scan networks that you own or are allowed to scan.** Security systems on the network may
> report a scan.

### Turn it on

1. Go to **Site Administration > Module Settings > VLAN/IP Manager**.
2. In the VLANs table, check the subnet. A new Kaya has one VLAN, **VLAN 1**, without a subnet. Enter
   yours, for example 192.168.1.0/24, and select **Save**.
3. Turn on **Network scan** for the VLAN and select **Save** again. Saving a new subnet always leaves
   scanning off, so that you never scan a network by mistake.

Only administrators can do this. It is off for every VLAN until you turn it on.

### Run a scan

1. Go to **VLAN/IP Manager > Network Scan** and choose the VLAN.
2. To check part of the subnet, enter the first and last address.
3. Select **Start scan**.

Administrators can start, cancel and schedule scans. Everyone with access to VLAN/IP Manager can
see the results. A scan of 254 addresses takes about 25 seconds, and the largest scan, 1,024 addresses,
about 90 seconds. You can leave the page while it runs.

If you cancel, Kaya keeps the results for the addresses it had already checked. If Kaya restarts
during a scan, that scan is marked **Interrupted** and nothing from it is saved.

### Scan automatically

Automatic scans are off until an administrator turns them on for a VLAN.

1. Go to **VLAN/IP Manager > Network Scan** and choose the VLAN.
2. Under **Automatic scans**, choose every 6 hours, every day or every week.
3. To check only part of the subnet, enter the first and last address. A VLAN with more than 1,024
   addresses needs a range. Kaya never leaves addresses out without telling you.
4. Select **Save**. The first scan starts within a few minutes.

Later scans start at about the same time of day. Only one scan runs at a time, so a scan may wait for
another one. If Kaya was off when a scan was due, it runs one scan a few minutes after it starts. An
interrupted scan isn't repeated; the next one runs at its usual time.

If you turn **Network scan** off for a VLAN, or change its subnet, its automatic scans are removed.
Turning scanning on again doesn't bring them back.

If an automatic scan is late, skipped or fails, the **Automatic scans** card says why.
**All automatic scans** lists every VLAN with a schedule, when there is more than this one.

### Understand the results

| You see | It means |
| --- | --- |
| **Managed** | You have a record for this address in this VLAN |
| **Needs review** | You have a record for this address, but in another VLAN or without a VLAN |
| **Not managed** | You have no record for this address. **Create record** opens the Add IP form with the address filled in. Nothing is saved until you save it |
| **In DHCP range** | The address is temporary. Another device may use it later |
| **Ping** | The address answered a ping |
| **TCP port 443 open** or **refused** | It didn't answer a ping, but something answered on that port. Refused still means that something is there |
| **No reply at last check** | It answered before, but not in the last scan that checked it |
| **Stale** | It didn't reply at its last check, and was last seen more than 7 days ago |
| **First seen** and **Last seen** | The first and latest time that the address replied to a scan. The device may have changed in between |

**No reply doesn't mean that an address is free, or that a device has gone.** The device may be
asleep or may ignore Kaya. Check before you reuse an address.

Kaya can't show MAC addresses or manufacturers here. It runs in Docker, usually on a different
network from your devices, and MAC addresses don't cross routers.

### Clear old results

Use **All**, **No reply**, **Stale** and **Dismissed** to filter the list, and select addresses to:

- **Dismiss** them (editors and administrators). They move to **Dismissed** and stay there, even if they reply again. Kaya keeps
  their history. **Put back** returns them to the list.
- **Delete** them (administrators only). Kaya forgets them. If an address replies to a later scan, it comes back as new.

Kaya also deletes old results by itself. It deletes an address that hasn't been seen for 90 days and
didn't reply at its last check. An administrator can choose 30 days, 90 days, 1 year or never, under
**Site Administration > Module Settings > VLAN/IP Manager**.

Only a completed check counts. A cancelled, failed or interrupted scan never makes an address that
it didn't check look stale, and Kaya doesn't delete addresses that it hasn't checked again.

None of this changes your IP records, assets, DNS records, DHCP history or monitoring.

The same results also appear in Asset Manager under
[Discovered Devices](asset-manager.md#network-scan-results), for review only. Dismissing or deleting
a result here changes it there too.

### Scan history

**Scan history** shows the last 50 scans of the VLAN: when each one ran, whether an administrator or
a schedule started it, what it checked and how it ended.

### What Kaya sends

- At most two pings to each address, 100 each second in total.
- To addresses that don't answer: one short connection to each of TCP ports 22, 80, 443 and 445.
  Kaya closes it at once, sends no data and never tries to sign in.

### Limits

- Private IPv4 subnets only: 10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16.
- Up to 1,024 addresses in one scan. For a larger VLAN, enter a range.
- One scan at a time.
- Kaya keeps the last 50 scans and up to 4,096 addresses for each VLAN, whatever retention you
  choose. Dismissed addresses count too. At the limit, Kaya still updates the addresses it knows, but
  doesn't save new ones, and the scan result says how many. It never removes earlier ones to make
  room. To free space, an administrator can delete results or choose a shorter retention.
- A VLAN can't be scanned if its subnet overlaps another VLAN, or a network that Kaya's own
  containers use.

### Host names

Host name lookup is off by default. To turn it on, use **Look up host names** in the same settings.

Kaya then asks its DNS server for the name of each address that answered. If that server doesn't
know the name, it may ask your internet provider or another public DNS service. They could then
see which private addresses you use. To avoid that, make sure that your own DNS server answers
reverse lookups for your private subnets.

This doesn't change DNS Manager, Pi-hole or any DNS setting. Scans work the same without it.

### If you change a VLAN

If you change its subnet, Network Scan is turned off. Its automatic scans and its results for the
old subnet are removed. A running scan stops and saves nothing. Your managed records stay as they are. If you
delete a VLAN, its scan results are deleted with it.

### If no address answers

- Check that the server that runs Kaya can reach the VLAN.
- Check that your firewall lets that server send pings, or reach TCP ports 22, 80, 443 and 445.
- **Kaya has no network route to this subnet** means that no packet could be sent at all.
- **The part of Kaya that runs scans isn't responding** means that no scan can start. Restart Kaya.
- **Every address replied** usually means that a firewall is answering for them.

## Delete a VLAN

You can't delete a VLAN while IP records, DHCP ranges or Network Traffic mappings use it. Kaya
tells you what to move or remove first. Changes to VLANs are recorded in the audit log with their
old and new values.

## Permissions

Editors and administrators can change managed records. Verify the address,
network and ownership before enabling dependent monitoring.
