# Release acceptance

The plan for accepting a Kaya release candidate. Copy the results table into the
release audit, and record the exact commit and image digest with it. Repeat a check if
the code or an image changes afterwards.

Each check is one of:

- **Automated:** a test suite or scan. Repeatable, with made-up data.
- **Simulated:** the real programs, with stand-ins for part of the environment, such as
  disposable containers or a local copy of the image registry.
- **Real:** real hosts, networks and browsers. Only the owner can complete these.

## Plan

"Owner" means that a person must test it on real systems. Everything else is repeated by
the maintainer on the commit that will be tagged.

| Area | Automated | Simulated | Owner |
| --- | --- | --- | --- |
| New installation | Fresh database tests | `install-kaya.sh` in an empty Docker engine | [A](#a-installation-and-upgrade) |
| Upgrade from the latest stable release | Historical upgrade tests | `sudo kaya-upgrade` after its one-time setup, and the saved v0.40.1 `upgrade-kaya.sh` | [A](#a-installation-and-upgrade) |
| Settings and data kept | Migration tests | Every table compared before and after | [A](#a-installation-and-upgrade) |
| PostgreSQL and SQLite | Full suite with and without PostgreSQL | `phase7d` and `phase9` runtime scripts | Not needed |
| Backup, restore and rollback | Backup tests | Documented rollback steps | [B](#b-backup-and-recovery) |
| Two-node High Availability | HA tests with stand-in nodes | Not possible | [C](#c-high-availability) |
| SSH, RDP and VNC sessions, recording and MP4 export | Remote Manager tests | Browser sessions through Kaya to disposable targets | [D](#d-remote-manager) |
| Security Centre and PatchMon | Security Centre tests with sample data | Not possible | [E](#e-security-centre-and-patchmon) |
| Pi-hole | DNS Manager tests with sample data | Not possible | [F](#f-pi-hole) |
| VLAN/IP Manager | Module tests | Not needed | [G](#g-vlanip-manager) |
| Network discovery and standalone use | Module tests with sample scan and flow data | Pages open on an empty installation. Network Scan on an isolated Docker network | [H](#h-network-discovery-and-standalone-use) |
| Authentication and permissions | Sign-in, role and CSRF tests | Not needed | [I](#i-authentication-and-permissions) |
| Other integrations and everyday use | Module tests | Not possible | [J](#j-other-integrations-and-everyday-use) |
| Images | Trivy on Kaya, Agent, PostgreSQL and guacd | Not needed | Not needed |
| Code, dependencies and secrets | CodeQL, `pip-audit`, `npm audit`, gitleaks, Ruff | Not needed | Not needed |
| Documentation | Link and version checks | Not needed | [J](#j-other-integrations-and-everyday-use) |

The commands are in the workflows under `.github/workflows/` and in the
[deployment guide](deployment.md).

## Owner checklist

**Which build.** Before a release candidate exists, use the DEV build: follow
[Upgrade a DEV installation](deployment.md#upgrade-a-dev-installation), and compare the
commit in **About Kaya** with the one in the [release audit](release-audit.md). After
that, use the `-rc` build. Do not accept a release from tests of an older commit.

**Order.** Start with A and B, because the others need a working installation. The rest can
be done in any order.

**Safety.** Do not use a production system for C, or as the first system for A. Give a copy
of a real installation no access to your real integrations.

**Pass or fail.** A section passes only when every expected result is seen. Anything else is
a fail, even if a retry works. The "Fail" line in each section lists results that block the
release. At a fail, stop that section, keep the logs (`docker compose logs --no-color`),
and check them for passwords or tokens before sharing them.

### A. Installation and upgrade

**You need:** an empty Linux host with Docker, and a copy of a real v0.40.1 installation made
from a backup.

| Build | New installation | Upgrade |
| --- | --- | --- |
| DEV | [Install a DEV build](deployment.md#upgrade-a-dev-installation) | On the copy only, run the [DEV upgrade](deployment.md#upgrade-a-dev-installation). Confirm the move from stable to DEV |
| `-rc` | The scripts do not accept `-rc` builds. Use the tag's `docker-compose.yml`, with only `KAYA_VERSION=vX.Y.Z-rc.N` in `.env`, and run `docker compose up -d` | Back up first. Replace `docker-compose.yml` with the tag's file, change `KAYA_VERSION`, then run `docker compose pull` and `docker compose up -d --wait` |

The setup token is in `docker compose logs kaya`. When the stable release is published,
repeat steps 1, 4 and 7 with the real scripts before you upgrade production.

| Step | Expected result |
| --- | --- |
| 1. Install the candidate on the empty host | All containers are healthy and `/setup` opens |
| 2. Create the first administrator, sign out and sign in | Sign-in works and the setup page is closed |
| 3. On the copy, write down the number of assets, IP addresses, runbooks and users | |
| 4. On the copy, do the [one-time setup](deployment.md#set-up-the-upgrade-command) and upgrade with `sudo kaya-upgrade` (add `--dev` for a DEV build) | It names the right folder and target. Progress and elapsed time stay visible. All containers are healthy, and About Kaya shows the new version or commit |
| 5. Run `docker compose ps`, if you use the Flow Collector | Every Kaya container has the same image, and flow data still arrives |
| 6. Run the same upgrade command again | It says that nothing needs to change, and nothing restarts |
| 7. Compare the numbers from step 3 | They are the same |
| 8. Open a saved secret and a runbook with images. Sign in with two-factor | All work without entering anything again |
| 9. Roll back with the [documented steps](deployment.md#roll-back-or-recover) | v0.40.1 runs with the data from step 3 |

**The upgrade command.** These are
[mandatory](../Kaya_Engineering_Standards/standards/GIT_AND_RELEASE_STANDARD.md#installation-and-upgrades)
for every release. Run them on the copy, and record each result:

| Step | Expected result |
| --- | --- |
| 10. Run `sudo kaya-upgrade --check` before step 4 | It names the target and changes nothing |
| 11. Disconnect the copy from the internet and run `sudo kaya-upgrade` | It says why it stopped. No older script runs, and nothing changes |
| 12. Run `sudo kaya-upgrade` on a DEV installation | It says that it stays on DEV |
| 13. Run `sudo kaya-upgrade --dev --commit SHA` for one published build | Exactly that build is installed |
| 14. If this release changes `kaya-launcher.sh`, start from the previous version of the command | It updates itself and then finishes the upgrade |
| 15. Run `ls -l /usr/local/sbin/kaya-upgrade /etc/kaya-upgrade.conf` | Both belong to root, and only root can write to them |
| 16. Run `tests/test_managed_upgrade.py` on the release commit, on Linux | All tests pass |

**Fail:** a deviation from the mandatory upgrade process, any missing record, a saved secret that does not open, or a rollback that needs an
undocumented step.

### B. Backup and recovery

**You need:** the upgraded copy from A.

| Step | Expected result |
| --- | --- |
| 1. Make a database backup with the [documented command](deployment.md#postgresql-backups-and-restore). Then add an asset called `after-backup` | The command ends without an error and the file is in `postgres-backups` |
| 2. Restore the backup into a new database, as documented, and start Kaya with it | Kaya starts and `after-backup` is gone |
| 3. Open a saved secret and sign in as another user | Both work |
| 4. If Security Centre was set up, open it | It shows **Needs revalidation** and contacts nothing until you activate it again |
| 5. If you use Backup Manager, back up one test container and restore it to a disposable target | The restored files match the originals |

**Fail:** a restore that loses data from before the backup, or Security Centre contacting
PatchMon before you activate it.

### C. High Availability

**You need:** two non-production Pi-hole nodes with the same version, on the same network. An
unused virtual IP address. A test client on that network. Console access to both nodes that
does not depend on their DNS. In the commands, use your own addresses and interface name.

For DNS + DHCP, no other DHCP server may answer on the test network.

**Set up**

| Step | Expected result |
| --- | --- |
| 1. Create the cluster with the [guided setup](guides/high-availability.mdx#guided-setup) and install both agents | Both agents are 0.2.15 or newer and live. Validation has no blocking item |
| 2. On each node, run `ip -4 address show dev <interface>` | Only the active node has the virtual IP |
| 3. On each node, run `sudo ss -lunp 'sport = :67'` (DNS + DHCP only) | Only the active node listens |
| 4. On the client, run `dig @<virtual-ip> example.com`, then renew its lease | An answer arrives. The client's DNS server is the virtual IP |

**Planned failover**

| Step | Expected result |
| --- | --- |
| 5. On the client, repeat `dig +time=1 +tries=1 @<virtual-ip> example.com` every second, and leave it running for steps 6 to 12 | Answers arrive |
| 6. Start a controlled failover in Kaya | Every stage completes. Steps 2 and 3 now show only the other node |

**Node failure**

| Step | Expected result |
| --- | --- |
| 7. Turn on automatic failover. Switch off the active node at its power, not by a clean shutdown | Answers return within two minutes. The other node has the virtual IP and serves DHCP. Kaya shows reduced redundancy |
| 8. Renew the client's lease | It keeps its address |

**Recovery and rejoining**

| Step | Expected result |
| --- | --- |
| 9. Switch the failed node on again | It does not take the virtual IP or serve DHCP. Kaya shows it move through the recovery stages to **Standby — Ready** |
| 10. Compare a local DNS record that you added while it was off | After the synchronisation, both nodes have it |
| 11. Start a controlled failback | The preferred node becomes active, and the client keeps its address |

**Without Kaya**

| Step | Expected result |
| --- | --- |
| 12. Stop Kaya and repeat step 7. Then start Kaya | Failover works without Kaya. Afterwards Kaya shows the real active node |
| 13. Open **Activity** and download the report | The events are listed in order. No password, token or lease contents are shown |

**Fail:** both nodes hold the virtual IP or serve DHCP at the same time, even briefly; the
recovered node takes over by itself; or answers stop for more than two minutes.

### D. Remote Manager

**You need:** one Linux SSH host, one Windows computer with Remote Desktop and network-level
sign-in on, and one VNC host. Trust all three. Connect through your usual reverse proxy, not
directly to port 8080. Use test accounts.

| Step | Expected result |
| --- | --- |
| 1. SSH: open a session, run `top`, resize the window, close it | The host key is shown for approval first. The display follows the new size, and the session ends when closed |
| 2. RDP: trust the Windows certificate, then open a session | The desktop appears. Keyboard, mouse and clipboard follow the host's settings |
| 3. RDP: work for 10 minutes. Resize the window, disconnect and reconnect | No freeze, and Windows shows no session left connected |
| 4. RDP: try a wrong password | A clear message, and no desktop |
| 5. RDP: point the entry at another Windows host, or replace the certificate | Kaya refuses to connect until you trust the new certificate |
| 6. VNC: open a session, then try a wrong password | The first works. The second fails with a clear message |
| 7. Turn on recording. Record at least two minutes of RDP and of VNC, then play both | Both play, and show what you did |
| 8. As an administrator, download both as MP4 | Both open in a normal video player, with the same length and picture |
| 9. As a user who has Remote Manager access but is not an administrator, open the **Recordings** address | Refused |
| 10. As a user without Remote Manager access, open a host's address | Refused |

**Fail:** a connection to a host with a changed certificate or key, a session opened by a user
without access, or a recording that does not play.

**MP4 needs Linux 6.2 or later** on the Docker host. Check with `uname -r`. On an older kernel,
step 8 has a different expected result: the recordings pages say why MP4 export is off, and
**WebM** downloads a file that plays in a browser. That is a pass.

### E. Security Centre and PatchMon

**You need:** a PatchMon server with at least one Debian and one Ubuntu host, and an API key
with only `host:get`. Up to 800 MB for the downloads.

| Step | Expected result |
| --- | --- |
| 1. Open Security Centre's address as a user without its permission | It is not in the menu, and the address is refused |
| 2. Add PatchMon, test the connection, save and enable, then activate | Your hosts appear |
| 3. Compare one host with PatchMon | The outstanding updates and the reboot status match |
| 4. Turn on vulnerability intelligence and wait for the first download | Every source shows as up to date |
| 5. Check one reported CVE on its host with `apt policy <package>` | The installed and fixed versions match |
| 6. Install that update, and wait for the next PatchMon report and Kaya check | The CVE is no longer outstanding |
| 7. Stop PatchMon, or block its address, and wait for the next check | Kaya shows the problem and keeps the last data, marked as old |
| 8. Pause, then activate again | Checks stop and start as shown |

**Fail:** a host shown as up to date when PatchMon lists updates, or any change made on a host.

### F. Pi-hole

**You need:** a Pi-hole, an application password for it, and a client that uses it for DNS. AdGuard
Home users should repeat steps 1 to 4 with it.

| Step | Expected result |
| --- | --- |
| 1. In Site Administration, turn on DNS Manager, then add and test the provider | The test passes. The password is not shown again |
| 2. Wait for a collection, or choose **Refresh now** | Total queries, clients and blocked queries are close to Pi-hole's own dashboard for the same period |
| 3. On the client, look up a name that you have not used before | The query appears in the query log for that client |
| 4. Open the client's page and flag that query | It is flagged, and no error is shown |
| 5. If Pi-hole serves DHCP, compare the leases | They match |
| 6. Enter a wrong password in the provider and save | Kaya shows a clear error and keeps the earlier data |
| 7. If you use High Availability, select the cluster as the provider and fail over | Data continues under the same provider |

**Fail:** queries shown for the wrong client, a password visible anywhere, or a changed
Pi-hole setting that you did not ask for.

### G. VLAN/IP Manager

**You need:** editor and read-only test accounts, and one real device that answers ping.

| Step | Expected result |
| --- | --- |
| 1. In Site Administration, add a VLAN with a subnet and two DHCP ranges | Both ranges are saved |
| 2. As the editor, create a record for the real device | It appears under the right VLAN and category |
| 3. Create the same address again in the same VLAN, then an invalid one such as `10.0.0.999` | Both are refused with a clear message, and nothing is saved |
| 4. Choose **Ping** | The result matches a ping from the Kaya host |
| 5. Filter and search. Change the category of several records at once | Only the selected records change |
| 6. Turn on Uptime for the record and unplug the device | Kaya shows it as down, then as up again |
| 7. Export the list | The file has the records that the filter shows |
| 8. As the read-only user, open a record and its edit address | It can be read. Editing is refused |

**Fail:** a lost or duplicated record, or a change made by the read-only user.

### H. Network discovery and standalone use

Kaya must work without any integration. **Discovered Devices** in Asset Manager lists what Network Scan,
DNS Manager, DHCP or Network Traffic has seen, for people to review. Network Scan is off until an
administrator turns it on for a VLAN.

**You need:** the empty installation from A for steps 1 to 3. For steps 4 to 7, the Pi-hole from F.
For step 8, a router that sends NetFlow v9 or Cisco NSEL. For steps 9 to 14, a private network that you are
allowed to scan, and the editor and read-only accounts from G.

| Step | Expected result |
| --- | --- |
| 1. With no integrations, open every module in the menu | Each page opens. Empty pages explain what to set up |
| 2. Add an asset, an IP address, a runbook and a secret | All are saved and open again |
| 3. Disconnect the Docker host from the internet and repeat step 2 | They still work. About Kaya shows that it could not check for updates |
| 4. With the Pi-hole connected, open **Discovered Devices** | Devices from DNS and DHCP are listed with their source. None is an asset yet |
| 5. Adopt one device as a new asset, and one into an existing asset | One asset is created and one is linked. The rest are unchanged |
| 6. Dismiss a device | It leaves the list and stays away after the next collection |
| 7. As an editor, try to adopt a device | Refused. Only administrators can |
| 8. Add the router as a source and turn on **Flow discovery**. Generate traffic | The device appears under **Network Traffic → Discovery**, with the right source |
| 9. In Site Administration, give a VLAN its subnet and turn on Network Scan. Run a scan from **VLAN/IP Manager → Network Scan** | Devices that reply are listed. No IP record or asset is created |
| 10. Choose **Create record** for one result | The ordinary form opens with the address filled in. One record is saved |
| 11. Turn on automatic scans for the VLAN | The first scan starts by itself within a few minutes |
| 12. Stop Kaya until after the next scan is due, then start it | One scan runs, not several. Each scan appears once in the history |
| 13. With the Pi-hole connected, renew a client's lease while a scan runs | DNS Manager and the client's Dynamic record update as they did before. The scan changes neither |
| 14. Open Network Scan as the editor, then as the read-only user | The editor can create records and dismiss results, but can't start a scan. The read-only user can only look |

**Fail:** an asset or IP record created, changed or merged without your action, a scan of a network that
you didn't choose, or a module that needs an integration to open.

### I. Authentication and permissions

**You need:** an administrator, an editor and a read-only test account, and two browsers. Your
single sign-on provider, if you use one.

| Step | Expected result |
| --- | --- |
| 1. Enter a wrong password five times, then the right one | Sign-in stays blocked for up to 15 minutes. The message does not say whether the account exists |
| 2. Turn on two-factor sign-in, sign out and sign in | The code is required, and a wrong code is refused |
| 3. As the read-only user, try to edit an asset and a runbook | Refused, also when you open the edit address directly |
| 4. As the editor, open Site Administration, Team and About Kaya | Refused. They are for administrators |
| 5. Remove one module from the editor, then open its address | Refused, and it is not in the menu |
| 6. Sign in as the editor in the second browser. As the administrator, save a change to that account | The second browser must sign in again and cannot open a remote session |
| 7. Disable the read-only account while it is signed in | Its next page asks for sign-in, which is refused |
| 8. Sign in with single sign-on as an existing and as a new user | The roles are the ones you set. A new user gets no more than the default role |
| 9. Open the audit log | Steps 1 to 8 are listed, without passwords or codes |

**Fail:** any page or action that a user should not have, or a secret in the audit log.

### J. Other integrations and everyday use

**You need:** the integrations that you really use.

| Step | Expected result |
| --- | --- |
| 1. Test each one: Docker Agent, backup targets, notifications, WAN monitoring, flow collection, domain checks | Each connection test passes and new data arrives |
| 2. Send a test notification | It arrives, and its link opens the right page |
| 3. Send a file with Secure Send and open it from outside your network | It opens within its limits, then expires |
| 4. Open the dashboard on a phone, in the light and dark themes | Everything is readable and nothing overlaps |
| 5. Follow the upgrade guide and one module guide as written | The steps and links are correct |

**Fail:** an integration that worked in v0.40.1 and does not work now.

## Results

| Section | Commit and image digest | Kaya version | Date | Tester | Pass or fail | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| A | | | | | | |
| B | | | | | | |
| C | | | | | | |
| D | | | | | | |
| E | | | | | | |
| F | | | | | | |
| G | | | | | | |
| H | | | | | | |
| I | | | | | | |
| J | | | | | | |
