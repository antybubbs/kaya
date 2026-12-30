# Security Centre

Use **Synchronise now** on Overview or Patch Compliance to request a read-only import. Kaya queues the request and its background worker normally starts it within a few seconds, so you can keep using Kaya. While it works, a **Synchronising** marker appears in the top bar of every Security Centre page, Overview shows the current step, and a message tells you when it finishes. Pages don't reload by themselves; choose **Refresh** to see the new figures. Without JavaScript, refresh the page to check progress. Clicking again, or a second person clicking, joins the same request. Each request is recorded in the audit log, and one integration can be requested at most once a minute. If the request waits for more than a minute, Kaya says the sync worker may not be running; administrators should then check Kaya's service logs. Editing, pausing or restoring an integration cancels a waiting request, and Kaya says so. A failed import, an unavailable source or an agent that is no longer reporting makes the affected evidence historical. After two configured sync intervals without success, Kaya marks the integration stale. The Overview adds up only hosts with current evidence. When some hosts are left out, the totals are marked **Incomplete**. When no host is current, the page shows last-known values marked **Stale** or **Unavailable**. An asterisk (*) marks a last-known count, and a figure PatchMon did not report shows as **Unknown**. A zero means the reported counts are known. Removing one integration keeps the module active if another enabled, validated PatchMon integration remains.

Security Centre is an optional, vendor-neutral visibility module for homelab and small infrastructure environments. It is disabled by default and does not make external network requests while disabled.

Phase 1B adds a read-only PatchMon integration. Kaya uses the documented PatchMon Integration API with a credential scoped to `host:get`; it reads hosts, host statistics and package evidence only. It never calls destructive endpoints or performs remediation. PatchMon server code is not bundled with Kaya.

Administrators set up the module in **System Settings → Site Administration → Module Settings → Security Centre**. The **Setup checklist** on that page shows what is done and what comes next:

1. Open **Add integration** and enter a name and a unique key.
2. Enter the PatchMon HTTPS address and an Integration API key and secret with `host:get` only.
3. Choose **Test connection**. Kaya saves the details with polling off and shows the result beside the integration.
4. Choose **Save and enable** to turn polling on.
5. Choose **Activate Security Centre**. The button is unavailable until an enabled integration has passed its test.
6. Give users the Security Centre permission in **Team → Users**. This is possible once the module is active, and the page lists who has access.

Credentials are encrypted at rest and are never shown again. **Replace credentials** starts with an empty key and secret, tests them, and leaves polling off until you enable it again. Turning polling off keeps the evidence. **Remove** deletes the integration's credential, imported hosts, package evidence, history and asset links, and asks for confirmation first. The same page sets how often Kaya synchronises and how long it keeps evidence. Several PatchMon servers can be added with different keys. For private PatchMon deployments, add only the approved destination ranges under **Advanced connection options**; TLS certificate verification remains enabled and an optional private CA bundle may be supplied.

The integration consumes the documented PatchMon host and package response shape: host update and reboot fields and counts are top-level host properties, while package evidence uses explicit `needs_update` and `is_security_update` booleans. Unsupported or incomplete responses fail closed and are recorded as redacted integration errors; a missing count is shown as unknown rather than zero. Polling remains disabled until Security Centre is active and the source has been successfully validated. A restored database requires revalidation before polling resumes. Each PatchMon request is limited to 30 seconds and a whole import to two minutes. After a failure Kaya retries by itself, waiting 1, 2, 4, 8 and then 16 minutes between attempts; **Synchronise now** skips the wait. Failed attempts are deleted after the same retention period as other evidence. Module pages show only a short summary, such as **Couldn't reach PatchMon** or **Credential rejected**; the detail is in Site Administration. The UI also shows the last successful synchronisation and integration health.

Security Centre access is a separate per-user module permission; administrator status alone does not grant module access. While the module is inactive, administrators who open it see setup guidance and other users are refused. PatchMon hosts are retained as read-only evidence. The **Overview** lists up to eight hosts that need attention: security updates first, then hosts without current evidence, then other updates. Its charts and **View all** link open the matching **Patch Compliance** filter. **Patch Compliance** lists every host in the same priority order. Search by name, hostname or IP address; filter by host group, operating system, patch status, reporting state or reboot required; and select a column heading to sort. Filters and sorting stay in place as you change page. **Export CSV** downloads every host that matches the current filters, not just the page on screen, and each export is recorded in the audit log. Asset names appear only for users with Asset Manager access; other users see **Mapped** or **Not mapped**. Unknown or stale provider data is shown as unknown or stale, not as a clean result. A host page shows its summary, security updates, other updates, installed packages and import history in separate tabs. **History** covers up to 20 recent imports that Kaya still retains. Failed imports in a row share one entry, which gives the number of attempts and a short reason. A failed import never changes the last successful evidence, and Kaya keeps only its times and reason. PatchMon supplies a package category but not the repository an update comes from. Asset Manager associations are never automatic: an administrator with Asset Manager permission must explicitly select an existing asset from the host detail page. Kaya does not install agents, change PatchMon state, or execute package updates.

## Retire or delete a host

When you reinstall a machine, PatchMon gives it a new record, and the old one stays in Kaya as a stale host. An administrator with Security Centre access can put the old one away. Open the **…** menu on the host's row in **Patch Compliance**, or on its page. On a phone, use the host's page.

Check the **PatchMon host ID** and the last check-in first: both records can have the same name and address. Kaya never decides from a name or address that two records are the same machine.

| Action | What it does |
|---|---|
| **Retire host** | Takes the host out of compliance totals, vulnerability counts, recommended actions and stale warnings. Its evidence and asset link are kept, and imports leave it alone. Everyone with Security Centre access can find it under **Retired hosts** |
| **Reinstate host** | Makes a retired host active again. Its evidence is out of date until the next synchronisation |
| **Delete permanently** | Only for retired hosts. Deletes the host, its import history, package lists, vulnerability history and asset link, after showing how much there is. Other hosts, the asset itself and PatchMon aren't changed |

A deleted host doesn't come back at the next synchronisation. Kaya keeps its name and PatchMon host ID under **Deleted hosts** to skip it. **Allow import** removes that entry, so the next synchronisation can import the host as a new one.

If the agent of a retired or deleted host checks in again, administrators see **Reporting again** on Overview and Patch Compliance. Kaya still doesn't import it until you reinstate it or allow it.

Things to know:

- Your retention setting still applies to retired hosts, so older import history expires as it does for any host.
- A retired host's vulnerability results stay as they were. Kaya checks it again if you reinstate it, so it keeps downloading advisories for the host's Ubuntu or Debian release. Deleting the host stops that if no other host needs them.
- If Kaya is checking hosts for vulnerabilities, deleting waits: try again a few minutes later.
- Restoring a backup brings back the hosts, and the retired and deleted entries, as they were when it was made. A host deleted after that returns, and you need to delete it again.
- Removing an integration also removes its retired and deleted hosts. If you add the same server again, all of its hosts are imported.

## Vulnerabilities and threat intelligence

Security Centre can download public security advisories and check your packages against them. This happens inside Kaya: it downloads public files and sends nothing about your hosts or packages. Kaya reports problems but never installs updates or scans hosts.

### Turn it on

1. Open **System Settings → Site Administration → Module Settings → Security Centre** and find **Vulnerability intelligence**.
2. Read the note about downloads and disk space, then turn on the switch.
3. If Security Centre isn't active yet, choose **Activate Security Centre**. Updates start within a few seconds.
4. Give users the Security Centre permission in **Team → Users**.

PatchMon isn't required. Without it you can browse published CVEs, but Kaya can't tell which ones affect you. To check your own hosts, connect PatchMon as described above. Do that first if you can: when a new Ubuntu or Debian release appears in your inventory, Kaya repeats the large CVE download once, to add older CVEs for that release.

The first update downloads up to 800 MB and can take from a few minutes to half an hour. Results for your hosts appear first; descriptions and severity scores follow. You can keep using Kaya, and an interrupted import continues where it stopped.

### Choose what to download

Under **Sources and schedule** you can turn individual sources off, set how often they are checked, and choose which CVEs to keep:

- **Recent and relevant** (recommended) keeps the last two years, everything known to be exploited, and every CVE that your distributions track.
- **Every CVE** keeps about 450,000 records.
- **Last month onwards** skips the large first download. Choose it before activating Security Centre. Older CVEs still get results, but may have no severity score.

Kaya picks Ubuntu or Debian advisories by itself, for the releases in your inventory.

### Read the results

**Vulnerabilities** lists CVEs in your own hosts' packages, with those you should deal with first at the top. **Threat Intelligence** lists newly published and known exploited CVEs, whether or not they affect you. Select a CVE to see each host's result and the evidence for it.

| Result | Meaning |
|---|---|
| **Vulnerable version** | The distribution lists the installed version of a source package as vulnerable, and Kaya can tell that a package built from it is installed. This is applicability: it doesn't show which installed package contains the affected code, or whether that code is running or reachable |
| **Potential match** | The version is listed, but something can't be proved, usually that the package is still installed. The reason is shown |
| **Remediated** | It was vulnerable, and the package has since been updated or removed |
| **Not affected** | The installed version has the fix, or the distribution says it isn't affected |
| **Not enough evidence** | Kaya can't check this host any more, for example after an upgrade to an unsupported release |

Things to know:

- **Fix available** is separate from the result. A CVE can affect you before a fix exists.
- **Why "vulnerable version" and not "affected".** Debian and Ubuntu publish advisories for source packages. One source builds several packages: Debian builds seven from `perl`, for example, and only `perl-modules-5.36` contains the `Module::Load` code behind CVE-2026-151128. A minimal host with only `perl-base` has a vulnerable version of `perl` without the affected code. Kaya lists every installed package built from the source instead of naming one, and never treats the number of installed packages as proof that the affected code is there.
- **Potential match** often means that PatchMon can't show whether a package is still installed. It also lists packages that were removed but left configuration behind. To clear these on a host, run `sudo apt purge '~c'` after checking what it would remove.
- **Known exploited** means attackers have used the CVE somewhere. It isn't evidence that you were attacked.
- **Not scored** means that nobody has published a severity score. It doesn't mean low severity.
- **Kernels** appear once per host, because an older kernel can lack thousands of fixes. Restart after a kernel update: Kaya can't see which one is running.
- These numbers are different CVEs. The update counts on Overview and Patch Compliance are packages, so the two don't match.
- **No local match found** isn't proof that you're safe. Kaya checks packages from supported Ubuntu and Debian releases, not containers, Snap packages, appliances or software installed another way.
- **Packages from other repositories,** such as a PPA or a vendor's own repository, are compared with Ubuntu's or Debian's advisories. PatchMon doesn't say where a package came from. When the version shows it was built elsewhere, an older one is only ever **Potentially affected**, never confirmed, and a newer one shows nothing even if the vendor has its own fix to install. A vendor package that uses Ubuntu's or Debian's own name and numbering can't be told apart.
- **Ubuntu Pro and Livepatch** aren't visible to Kaya. Fixes that need Ubuntu Pro are marked **Fix needs Ubuntu Pro**, whether or not the host has it. A kernel patched by Livepatch still shows as behind until a newer kernel package is installed and the host restarts.

Supported systems are Ubuntu 22.04, 24.04, 26.04 and 26.10, and Debian 12 and 13. Others are shown as unsupported. Results for Ubuntu 22.04 and 24.04 and Debian 12 have been checked against official data on real systems; the newer releases use the same data and rules but haven't been checked that way yet.
- **While data is downloading again,** after it was removed or a backup was restored, pages say your hosts are being checked again and how many earlier results are kept. Nothing is marked fixed because data is missing, and nothing is shown as safe.

### Vulnerabilities on a host

A host's **Vulnerabilities** tab is arranged around what you can do. **Recommended actions** comes first, in a fixed order: updates that fix known exploited CVEs, the other updates the host is offered, fixes the host isn't offered yet, packages to check, packages without security support, and what can't be fixed yet. A restart is added when PatchMon reports that one is needed.

Below it, every open CVE is in exactly one place, and the counts are of different CVEs:

| Section | What it holds |
|---|---|
| **Fix available** | One entry per source package. **Update offered**: the host's package manager offers a version with the fix. **Check the offered version**: an update is offered, but its version can't be related reliably to the vendor's fixed version, for example a package numbered differently from its source, so check it on the host. **Fix not offered yet**: the vendor has published a fix, but the host doesn't offer it, usually because its package lists are out of date or it doesn't use the vendor's security repository |
| **Awaiting vendor** | No fix to install. **No fix yet**; **Deferred by the vendor**, when Debian calls the issue minor, postpones it to a routine update, or doesn't plan to fix it; and **No longer supported**, when the vendor has ended security updates for the package |
| **Needs verification** | Results Kaya can't confirm, such as a package PatchMon lists that may have been removed |
| **Remediated** | Fixed by an update or removal. A result that changes only because the vendor's advisory or Kaya's rules changed is never counted here |

Each update shows the version to install, how many CVEs it addresses, their severities, and the vendor's notice: Debian's DSA or DLA, or Ubuntu's USN. Kaya says an update addresses CVEs *listed against* the source package, not that they all affect the host.

**Commands.** Kaya never runs commands and can't install anything. For an offered update it shows, in order: a read-only check of the installed and offered versions, a preview that installs nothing (`apt-get --simulate`), the command that changes the system, and a read-only check of the result. Each is marked **Read-only** or **Changes the system**. Review the preview before running anything. Commands are shown only for packages Kaya knows are installed, and only names that follow Debian's package-name rules are ever included. For packages that may have been removed, Kaya shows only a read-only `dpkg-query` check.

**Each CVE's page** explains it in this order: what it is, what could happen (the published CVSS vector in plain words), why it appears against your hosts, what is known and what Kaya can't see, how to fix it, how to check, and the original description, scores and vendor data, unchanged.

### If something goes wrong

- **Debian security notices are failing.** Results are complete without them. Updates just don't show their DSA or DLA numbers until the list downloads again.
- **Hosts are still being checked.** Kaya has newer package lists or advisories and is working through your hosts. Results may be incomplete until the message goes, usually within a minute. If Kaya is restarted meanwhile, it continues where it stopped. **Your hosts couldn't be checked** means the last attempt failed; Kaya retries by itself.
- **A source is failing.** The settings page shows why. Kaya keeps using the last complete copy and retries by itself, waiting from 5 minutes up to 4 hours. **Update now** skips the wait.
- **Not enough free disk space.** The first import needs about 1 GB free in Kaya's data folder while it runs.
- **Waiting for the background worker.** Check Kaya's service logs.
- **"Kaya can't check this source's signature on this system".** Debian's package index is used only after Debian's signature is verified, which needs the `gpgv` program and Debian's archive keyring. Both are in Kaya's container image. On other installations, install the `gpgv` and `debian-archive-keyring` packages.
- **"The source's signed index has expired" or "an older signed index than before".** A Debian mirror or proxy sent out-of-date files. Kaya keeps the last good copy and retries. If it persists, check the server's clock and any proxy in between.
- **After restoring a backup, and once after upgrading,** Security Centre pauses with **Needs revalidation**. Kaya can't always tell a restore from the database alone, so restore procedures also run a command that requires it (see [Deployment](../deployment.md#postgresql-backups-and-restore)). Open Site Administration › Security Centre, test each integration's connection again, then activate Security Centre. Until then nothing is downloaded or polled. A disabled Security Centre stays disabled. PostgreSQL backups made by Kaya's backup worker leave out public vulnerability data, so Kaya downloads it again after activation (a few minutes) and keeps your results and their history. Without internet access, the sources show as failing and your earlier results are kept.

Turning vulnerability intelligence off stops updates and hides the results. Data already downloaded is kept. PostgreSQL backups made by Kaya's backup worker leave it out, because it can be downloaded again; SQLite backups include it.

### Remove downloaded data

To free the space, turn vulnerability intelligence off, then choose **Remove downloaded data** in the same panel and confirm. Kaya deletes the CVE catalogue, the distribution advisories and the results worked out from them. Your settings, each source's schedule, your hosts and the history of every result are kept. Turning intelligence on again downloads everything again, up to 800 MB.

### Package history

Kaya stores a host's package list again only when it changes, so hourly imports no longer fill the database. History and compliance figures are unchanged. Older history saved before this change is removed by the normal retention setting; your administrator can remove it sooner with `scripts/compact_patchmon_history.py`, after taking a backup.

Data comes from the CVE Program, CISA, Canonical (CC BY-SA 4.0) and the Debian Security Team. See [sources and licences](../modules/vulnerability-intelligence.md#sources-and-licences).
