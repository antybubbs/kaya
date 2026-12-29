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

| Area | Automated | Simulated | Real |
| --- | --- | --- | --- |
| New installation | Fresh database tests | `install-kaya.sh` in an empty Docker engine | [A](#a-installation-and-upgrade) |
| Upgrade from the latest stable release | Historical upgrade tests | Unmodified `upgrade-kaya.sh`, from the public release | [A](#a-installation-and-upgrade) |
| Settings and data kept | Migration tests | Every table compared before and after | [A](#a-installation-and-upgrade) |
| PostgreSQL and SQLite | Full suite with and without PostgreSQL | `phase7d` and `phase9` runtime scripts | |
| Backup, restore and rollback | Backup tests | Documented rollback steps | [B](#b-backup-and-restore) |
| Two-node High Availability | HA tests | | [C](#c-high-availability) |
| SSH, RDP and VNC sessions | Remote Manager tests | Browser sessions through Kaya to disposable targets, including RDP recording and MP4 export | [D](#d-remote-manager) |
| Security Centre | Security Centre tests | | [E](#e-security-centre) |
| Integrations and standalone use | Module tests | | [F](#f-integrations-and-everyday-use) |
| Images | Trivy on Kaya, Agent, PostgreSQL and guacd | | |
| Code, dependencies and secrets | CodeQL, `pip-audit`, `npm audit`, gitleaks, Ruff | | |
| Documentation | Link and version checks | | [F](#f-integrations-and-everyday-use) |

Run the automated checks on the commit that will be tagged. The commands are in the
workflows under `.github/workflows/` and in the [deployment guide](deployment.md).

## Owner checklist

Use the `-rc` build. Do not use a production system for C, or as the first system for A.
Stop at the first failure, keep the logs (`docker compose logs --no-color`), and check
them for passwords or tokens before sharing them.

A section passes only when every expected result is seen. Anything else is a fail, even
if a retry works. Record what you saw.

### A. Installation and upgrade

You need a test host, and a copy of a real v0.40.1 installation made from a backup.
Give the copy no access to your real integrations.

`install-kaya.sh` and `upgrade-kaya.sh` accept only stable versions such as `v0.41.0`, so
they refuse an `-rc` build. For the `-rc` build, in place of `vX.Y.Z-rc.N` use its tag:

- **New installation:** in an empty folder, download `docker-compose.yml` from the tag's
  page on GitHub, put `KAYA_VERSION=vX.Y.Z-rc.N` in a file named `.env`, and run
  `docker compose up -d`. The setup token is in `docker compose logs kaya`.
- **Upgrade:** back up as described in the
  [deployment guide](deployment.md#upgrade-a-dev-installation), step 2. Replace
  `docker-compose.yml` with the tag's file, change `KAYA_VERSION` in `.env`, and run
  `docker compose pull` and `docker compose up -d --wait`.

When the stable release is published, repeat steps 1, 4 and 5 with the real scripts before
you upgrade production.

| Step | Expected result |
| --- | --- |
| 1. Install the candidate on the empty test host | All containers are healthy and `/setup` opens |
| 2. Create the first administrator, sign out and sign in | Sign-in works and the setup page is closed |
| 3. On the copy, note the number of assets, IP addresses, runbooks and users | |
| 4. Upgrade the copy | All containers are healthy, and About Kaya shows the new version |
| 5. Compare the numbers from step 3 | They are the same |
| 6. Open a saved secret and a runbook with images. Sign in with two-factor | All work without entering anything again |
| 7. Roll back with the [documented steps](deployment.md#roll-back-or-recover) | v0.40.1 runs with the data from step 3 |

### B. Backup and restore

| Step | Expected result |
| --- | --- |
| 1. Make a backup on the upgraded copy, then add an asset called `after-backup` | The backup is reported as verified |
| 2. Restore the backup | Kaya starts and `after-backup` is gone |
| 3. If you use Security Centre, open it | It shows **Needs revalidation** and does not contact anything until you activate it again |

### C. High Availability

You need two non-production Pi-hole nodes, an unused virtual IP address and a test
client. Follow the ten steps in the
[verification checklist](guides/high-availability.mdx#beta-verification-checklist). Pass
only if all of these are also true:

- [ ] While you power off the active node, a repeated lookup such as
      `dig @<virtual-ip> example.com` recovers within two minutes.
- [ ] The same test works with Kaya stopped.
- [ ] Two nodes never hold the virtual IP or serve DHCP at the same time.
- [ ] The recovered node returns as standby and does not take over by itself.
- [ ] A controlled failback works, and the test client keeps its address.

### D. Remote Manager

You need one Linux SSH host, one Windows RDP host and one VNC host that you trust.
Connect through your usual reverse proxy, not directly to port 8080.

| Step | Expected result |
| --- | --- |
| 1. SSH: open a session, run `top`, resize the window, close it | The host key is shown for approval first. The display follows the new size, and the session ends when closed |
| 2. RDP: trust the certificate, then open a session with network-level sign-in | The desktop appears. Keyboard, mouse and clipboard follow the host's settings |
| 3. RDP: change the certificate on the host, or point the entry at another host | Kaya refuses to connect until you trust the new certificate |
| 4. VNC: open a session, then try a wrong password | The first works. The second fails with a clear message |
| 5. Record a short RDP session. Play it and download it as MP4 | Both play |
| 6. Sign in as a user without Remote Manager access and open a host's address | Access is refused |
| 7. Leave a session open and end your Kaya sign-in from another browser | You cannot open another session |

### E. Security Centre

| Step | Expected result |
| --- | --- |
| 1. Open Kaya as a user without the Security Centre permission | It is not in the menu, and its address is refused |
| 2. Connect PatchMon with a read-only key and activate Security Centre | Your hosts appear with the right number of updates |
| 3. Compare one host with PatchMon | The outstanding updates match |
| 4. Turn on vulnerability intelligence and wait for the first download | Every source shows as up to date |
| 5. Check one reported CVE on its host | The installed and fixed versions are right |
| 6. Pause, then activate again | Checks stop and start as shown |

### F. Integrations and everyday use

| Step | Expected result |
| --- | --- |
| 1. Test each integration that you use: single sign-on, Pi-hole or AdGuard, Docker Agent, backup targets, notifications, flow collection | Each connection test passes and new data arrives |
| 2. On the empty installation, use assets, IP addresses, runbooks and Secret Vault with no integrations | Every page works. Empty pages explain what to set up |
| 3. Send a file with Secure Send and open it from outside your network | It opens once within its limits, then expires |
| 4. Open the dashboard on a phone, in the light and dark themes | Everything is readable and nothing overlaps |
| 5. Follow the upgrade guide and one module guide as written | The steps and links are correct |

## Results

| Section | Commit and image digest | Kaya version | Date | Tester | Pass or fail | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| A | | | | | | |
| B | | | | | | |
| C | | | | | | |
| D | | | | | | |
| E | | | | | | |
| F | | | | | | |
