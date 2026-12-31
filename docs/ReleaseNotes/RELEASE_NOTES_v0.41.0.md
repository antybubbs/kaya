# Kaya v0.41.0

This release adds Security Centre and a single command for upgrades, and High Availability is no
longer Beta. It also fixes security issues in runbooks and session recordings.

**Before you upgrade, check four things:**

- If you use RDP, VNC or a shared Wallboard, read the advice about older logs under
  **Security fixes**.
- Set up the new upgrade command once, as described under **Upgrading**.
- MP4 export of RDP and VNC recordings now needs Linux 6.2 or later on the Docker host.
- If your first installation never started, see **Known problem** below.

## New: Security Centre

Security Centre is an optional module that shows which of your hosts need updates.
It is off until an administrator sets it up.

- **Patch compliance.** Connect one or more PatchMon servers, read-only, to see
  outstanding updates, reboots and package history for each host.
- **Vulnerability intelligence.** Kaya can download public CVE, CISA, Ubuntu and
  Debian advisories and compare them with your packages. This happens inside Kaya,
  which sends nothing about your hosts. It can download up to 800 MB.
- **Guidance only.** Kaya shows which updates fix which CVEs and the commands to
  use. It never installs updates or runs commands on your hosts.
- **Reinstalled a machine?** Administrators can retire its old record, which keeps the
  evidence but takes it out of every total, or delete it. It doesn't come back at the
  next synchronisation, and PatchMon isn't changed.
- **Restarts don't lose results.** If Kaya stops while it checks your hosts, it continues
  where it stopped. Pages say when results are still incomplete.

If you restore a backup later, Security Centre pauses with **Needs revalidation**.
Test each integration's connection again, then activate it. The same happens once
if you upgrade from a DEV build that already had it set up. See the
[Security Centre guide](https://github.com/antybubbs/kaya/blob/main/docs/guides/security-centre.md).

## High Availability is no longer Beta

High Availability for two Pi-hole v6 nodes is now a standard feature. It passed a real
node failure: the other node took over, and service later returned safely to the preferred node.

- **Nothing changes in how it works,** and existing clusters need no action.
- **It is still off until you turn it on,** now under **Site Administration → General → Optional
  Features**. That page was called Experimental Features.
- **It does not replace backups.** Test a failover on your own network before you rely on it. See the
  [High Availability guide](https://github.com/antybubbs/kaya/blob/main/docs/guides/high-availability.mdx).

Backup Manager is still Beta.

## Upgrading

Upgrading is now one short command:

```bash
sudo kaya-upgrade
```

**Install it once first,** with the short
[one-time setup](https://github.com/antybubbs/kaya/blob/main/docs/deployment.md#set-up-the-upgrade-command).
It works for v0.28.0 and later, with or without an `.env` file.

- **Always current and checked.** Each time, the command gets the newest upgrade script,
  compares it with GitHub's record, and updates itself if needed. If that fails, it stops. This
  is not a signature: it relies on GitHub and HTTPS.
- **Your folder and channel are remembered.** A DEV installation is never moved to stable by
  itself.
- **Delete saved copies of `upgrade-kaya.sh`.** A copy from v0.40.1 or earlier still upgrades
  Kaya, but without the checks and progress described here.
- **Your settings are kept,** including a Compose file that you edited. If you did not edit it,
  the script now also brings it up to date. If your edited file lacks something this release
  needs, the script says what and stops without changing anything.
- **The Flow Collector is upgraded too.** Before v0.40.1 it was started separately, and could
  stay on an old version that stopped working after an upgrade.
- **Kaya's keys are now in the automatic backup,** with the database and your settings. Uploads
  and recordings are not.
- **Clear progress.** The installer and the upgrade script number their stages, say when they
  are still working, and end with the version, time taken and, for an upgrade, the backups.
- **New options:** `--check` shows what would happen and changes nothing. `--dev` upgrades a
  test installation to the newest DEV build.

The Flow Collector is now always present, but stays off until you turn it on. It uses UDP
port 2055 on the server itself. If another program uses that port, set
`KAYA_FLOW_COLLECTOR_PORT` in `.env`.

For versions older than v0.28.0, or if the script stops, use the
[manual steps](https://github.com/antybubbs/kaya/blob/main/docs/deployment.md#manual-upgrade-from-older-layouts).

## Known problem: installers from v0.28.0 to v0.40.0

These versions of `install-kaya.sh` never gave PostgreSQL its password, so Kaya
does not start after a new installation. The v0.40.1 installer fixed this.

**If Kaya never started,** there is no Kaya data to save. Follow the
[manual steps](https://github.com/antybubbs/kaya/blob/main/docs/deployment.md#manual-upgrade-from-older-layouts)
and skip step 2, the database dump.

**If someone repaired the installation and it now holds data,** follow every
manual step. Step 2 makes a verified database dump and checks that the saved
password is the one in use. Stop if it does not print `safe to continue`.

In both cases, never run `docker compose down -v`. It deletes the database.

## Upgrade backups

**New backups are private.** The upgrade script now creates its backup folders so that
only their owner can read them. They contain password hashes and Kaya's encryption key, so
keep every copy private.

**Older backups may not be.** Earlier database dumps may be readable by every user
on the host, and they contain password hashes. Kaya does not change them. To
restrict them, use your own path if you set `KAYA_POSTGRES_BACKUP_DIR`:

```bash
sudo chmod 700 /opt/kaya/postgres-backups
sudo find /opt/kaya/postgres-backups -type d -exec chmod 700 {} +
sudo find /opt/kaya/postgres-backups -type f -exec chmod 600 {} +
```

If another account collects these backups, give it access again deliberately.

**Delete new backup folders yourself.** Backup retention does not remove them.
Each upgrade leaves one of each:

```bash
sudo find /opt/kaya/postgres-backups -maxdepth 1 -type d -name 'kaya-upgrade-*'
sudo find /opt/kaya -maxdepth 1 -type d -name '.kaya-upgrade-backup-*'
```

Keep the newest pair until you have checked the upgrade and have another verified
backup. Then delete older folders by name.

## Security advice: RDP and VNC

Remote Manager uses the official guacd 1.6.0 image. That image is built on Alpine
3.18, which no longer receives security fixes. This concerns the image's base
system, not the Apache Guacamole project. No official release on a
supported version exists yet. Vulnerability scanners may report no findings for
it. Treat that as unknown, not safe.

The risk applies when you open an RDP or VNC session, because guacd processes
data from the remote computer. Until a supported image is available:

- connect only to computers you trust
- if you do not use RDP or VNC, stop the service with `docker compose stop guacd`,
  and repeat this after each upgrade or `docker compose up`

## Known issue: Pillow

Security scanners report CVE-2026-137940 (medium) in Pillow 13.0.0, a library that Kaya uses for
photos and QR codes. Kaya does not use the affected feature. No fixed version of Pillow existed when this
release was prepared. The fix is planned for Kaya v0.41.1 in early January 2027.

## Security fixes

- **Runbooks.** Someone who can edit runbooks could write text that added hidden HTML
  attributes to a page, for example to disguise part of it. Kaya's browser policy already
  stopped scripts. This affects v0.19.0 to v0.40.1.
- **Tokens in Kaya's log.** This affects v0.40.1 and may affect earlier versions. Kaya no longer
  logs any of these:
  - The session token of each RDP and VNC connection, with the remote user name and password
    encrypted inside it. Reading them needs Kaya's encryption key.
  - Password reset links. Each works once, for up to one hour.
  - Shared Wallboard links. They work until you replace them, but also need the PIN or passcode.
  - Secure Send links, if opened on Kaya's own address by mistake. They also need the PIN and
    passphrase.

  **The upgrade cannot remove tokens from logs you already have.** Follow
  [Logs from v0.40.1 and earlier](https://github.com/antybubbs/kaya/blob/main/docs/deployment.md#logs-from-v0401-and-earlier),
  and check [what your reverse proxy records](https://github.com/antybubbs/kaya/blob/main/docs/deployment.md#proxy-logs).
- **Session recordings.** Kaya now accepts RDP and VNC recordings only as WebM video. A
  disguised file could make the MP4 export include another media file from the server.
  The MP4 converter also runs without Kaya's keys and with strict limits. Exports run one
  at a time, so a second one may ask you to try again.
- **MP4 export needs Linux 6.2 or later** on the Docker host, because it relies on a kernel
  feature called Landlock. Debian 12's standard kernel (6.1) and the original kernel of
  Ubuntu 22.04 (5.15) are too old. Check yours with `uname -r`. On an older kernel, Kaya
  explains why MP4 is off, and you can still play recordings and download them as WebM.
- **Kaya's image** now uses Debian 13. This removes eight critical advisories from the
  bundled system packages. The four that remain have no fix yet and are described in the
  [security guide](https://github.com/antybubbs/kaya/blob/main/docs/security.md#kaya-application-image).

## Fixed

- **Save settings** on the Site Administration page, and the buttons that turn on High Availability and
  Backup Manager, did nothing for administrators with access to the Uptime module. This also affects
  v0.40.1.
- Flagging a DNS query from a client's page saved the flag but then showed an error.
- An image used as a link in a runbook now shows the image.

## Improved

- Administrators can now adopt a discovered device that has no MAC address or DHCP
  client identifier, after confirming a warning. Kaya leaves the MAC address empty and
  records the decision in the audit log. See
  [Adopting without a hardware identifier](https://github.com/antybubbs/kaya/blob/main/docs/asset-discovery.md#adopting-without-a-hardware-identifier).
- The [upgrade guide](https://github.com/antybubbs/kaya/blob/main/docs/deployment.md#installation-and-upgrade)
  is shorter, and covers stable, DEV and manual upgrades. It explains
  how bundled versions such as PostgreSQL are updated, what is backed up, and how to
  roll back without deleting the current database.
- About Kaya no longer asks you to update bundled software such as Python or
  individual libraries. Kaya's maintainers do that in Kaya releases. The page
  lists only actions for you, and shows whether each known advisory needs you, a
  Kaya release, an updated image or an upstream fix. See
  [Security status](https://github.com/antybubbs/kaya/blob/main/docs/modules/site-administration.md#security-status).
- About Kaya now says when it cannot write to its data directory, what to fix, and
  that checks are not running. Before the first successful check, a security
  status with nothing recorded shows **Unknown**. See
  [Checks not running](https://github.com/antybubbs/kaya/blob/main/docs/modules/site-administration.md#checks-not-running).
- About Kaya now has separate tabs for system status, software, diagnostics and
  sessions.
- Settings switches now look and behave the same across Kaya, in both themes. Your
  saved settings are unchanged.
- Bundled Python and JavaScript libraries and the Docker Agent have been updated.
  Known security issues that remain are listed in the
  [security follow-ups](https://github.com/antybubbs/kaya/blob/main/docs/security/FOLLOW_UPS.md).
- Kaya now lists the third-party software, fonts and icons that it includes, with their
  licences, in [Third-party notices](https://github.com/antybubbs/kaya/blob/main/THIRD_PARTY_NOTICES.md).
