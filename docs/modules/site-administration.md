# Site Administration Module

**Kaya version:** `dev`  
**Documentation version:** `dev`

## Purpose

Site Administration is the central admin area for system settings, security, integrations, users, audit, and import/export. Module-owned categories and custom fields are managed from their module navigation bars.

## Routes

- `/admin`
- `/system/site-administration`
- `/system/audit-logs`
- `/system/about`
- `/team/users`
- `/team/users/new`
- `/team/users/{user_id}/edit`
- `/team/users/{user_id}/reset-2fa`
- `/data/import-export`

## Models Used

- `User`
- `UserModulePermission`
- `AppSession`
- `AuditLog`
- `RemoteManagerSetting`
- `DNSProviderConfig`
- `CustomField`
- `ManagedListItem`
- Several module tables for counts/import/export

## Settings

Site Administration includes settings for:

- General application identity
- Base URL
- GitHub/version checking
- Upload limits
- Security headers and trusted hosts
- RDP token lifetime
- Remote Manager / Guacamole
- DNS Manager / Pi-hole provider
- Asset Manager: asset tags, and the [network assignment history purge](../asset-assignment-history.md)
- VLAN/IP Manager: VLANs, DHCP ranges, and Network Scan permission, host names and retention
- Backup targets
- SMTP and email templates
- Uptime Wallboard sharing, restricted-session policy, monitor membership and display defaults

Settings are stored primarily in `remote_manager_settings` as key/value rows. This table is used for more than remote manager settings, including global site settings, backup targets, DNS flags, SMTP configuration, and security configuration.

## Permissions

- Admin only for most pages.
- User roles control actions, while module grants independently control which registered modules may be entered.
- Team → Users is the single place to assign enabled modules. New users receive no module access by default.
- Module-backed import/export, custom-field, and managed-list operations enforce the same module grant server-side.
- User profile security is separate and available to the current user.

## Workflows

- Create/edit users and assign searchable per-user module access.
- Reset user 2FA.
- View audit logs.
- View system/about information.
- Configure site/security/email/remote/DNS/backup settings.
- Test backup storage.
- Test DNS provider.
- Send test email.
- Import/export supported data.

## About Kaya

Administrators open **System Settings → About Kaya**. Overview separates the release channel from the runtime environment. A build labelled `dev`, a commit or a release candidate belongs to DEV. Use **Refresh** for a new local snapshot and **Live Performance** for sampling. The database version comes from the connected server. The latest verified backup date requires visible worker verification metadata and a matching archive size. Kaya does not rehash archives while rendering the page. Verify backups independently before recovery.

The foot of the sidebar shows the installed and the latest version in full to everyone who is signed in. When an update is available, select it to open the release notes. With the sidebar collapsed, only an available update shows, as an icon.

Kaya's maintainers update the software bundled with Kaya. You do not need to update Python, Node.js, PostgreSQL or individual libraries yourself. Overview lists what needs you under **Your actions**: a new Kaya release, a component that differs from Kaya's supported version, or a deployment problem such as a full disk. Fix version differences through the [supported release procedure](../deployment.md#installation-and-upgrade).

### Security status

Kaya shows every advisory in its available evidence, and who can act next. A component can have more than one status.

| Status | Meaning | What to do |
| --- | --- | --- |
| **Administrator action required** | The component differs from Kaya's supported version. This can include advisories that version may fix. | Follow the supported release procedure, then check again. |
| **Awaiting a Kaya release** | A fix exists, but Kaya's supported version does not include it. | Install the next Kaya release. Apply any mitigation shown. |
| **Awaiting an updated image** | A fix exists for a package inside a third-party image, but the image does not include it, or the image uses an unsupported container base. | Apply any mitigation shown. The image's publisher must update it before Kaya can adopt it. |
| **Awaiting an upstream fix** | No fix is listed. The details say if the distribution has postponed or declined one. | Apply any mitigation shown. Review the advisory. |

Counts show distinct advisories. One advisory can affect several packages, so the details can list more package records.

**Unsupported container base** describes the operating system inside an image, not the software it runs. For guacd 1.6.0, the official image uses Alpine Linux 3.18, which no longer gets security fixes. It does not mean that Apache Guacamole is unsupported.

**Scan coverage** shows how many components have a current scan. Components without one, such as Kaya's container system packages, need [release security reports](#optional-release-security-reports). This limits the evidence and is not a warning. It does not show that a component is safe or unsafe. Filter by **Not covered by a current scan** to see each one.

**Matches** means that the installed version is the one Kaya supports. It does not guarantee that the version is secure.

**Components & Security** supports search by component or advisory reference, status filters, column settings and export. Expand a name for advisories, mitigations, evidence, timestamps and the latest upstream release, which is for information only. For long advisory lists, select **Review all** to page through every record. Search hits appear first. Inventory exports include the visible summary and preview, not the entire scan artifact. **Diagnostics** contains system, storage and database details. **Sessions** shows up to 100 recent active sessions and retains its export restriction.

The application checks public registries and OSV daily, independently of Security Centre. **Check Security Status** requests another background run, at most once per 15 minutes. All workers share one record, `software-checks.json` in the Kaya data directory. It holds public package names, versions and advisories only. Each attempt is recorded before any request, so restarts reuse saved results instead of checking again. An interrupted check or a new Kaya build retries after one hour. If the data directory is not writable, [no checks run](#checks-not-running). Allow several minutes, then refresh. A partial run can retain earlier results. Data older than 25 hours is stale. If unavailable, check HTTPS access to GitHub, PyPI, the npm registry, OSV, nodejs.org and postgresql.org. Package queries send public dependency names and versions only. They exclude remote host details, credentials and host OS packages.

### Checks not running

If Kaya cannot write to its data directory, About Kaya says so and no release or security requests are sent. Saved results stay visible with their date. With no saved results, a status with no recorded components shows **Unknown**. Selecting **Check Security Status** queues nothing and is audited as `software_check_unavailable`.

1. On the Docker host, find the folder mounted at `/app/data`. The default is `./data` beside `docker-compose.yml`, or `KAYA_DATA_DIR` if set.
2. Check that it is not mounted read-only and that its disk is not full.
3. If `software-checks.json` or `software-checks.lock` in that folder is a directory, remove it once you have confirmed it is empty.
4. Run `docker compose restart kaya`. Startup gives the folder back to Kaya's user.
5. Open About Kaya and select **Check Security Status**. Otherwise Kaya tries again within an hour.

### Reading coverage

- Docker builds record the resolved Python and Debian package inventory, build time and available Git revisions. JavaScript versions come from installed package manifests or the release lock. Lock-only checks describe the release input, including optional and build dependencies. They do not prove installation.
- Configured image overrides are only shown if passed to the Kaya process as explicit standard numeric `KAYA_POSTGRES_IMAGE` or `KAYA_GUACD_IMAGE` values. Compose interpolation alone does not expose them inside the app. Docker Agent versions come from last reports and may be stale. A source revision is not a remote version.
- No known findings applies only to the displayed scan. Unknown means that usable evidence is missing, incomplete or stale. An advisory without a listed fix may still need mitigation. Review the original advisory before acting.

### Optional release security reports

Use trusted, unmodified security workflow artifacts. Mount a directory read-only at `/etc/kaya/scans` inside Kaya. Do not mount the Docker socket. Kaya cannot collect these reports itself. GitHub requires a signed-in account to download workflow artifacts, even for a public repository, and Kaya releases do not yet publish a security manifest. The workflow also scans its own build, whose image ID differs from the published image. This is a recorded [follow-up](../security/FOLLOW_UPS.md). Refresh reports and the deployment mapping together whenever containers change.

1. For a Python or npm audit, place `pip-source.json` and `pip-audit.json`, or `npm-source.json` and `npm-audit.json`, at the directory root. Positive findings supplement OSV only for a matching build commit and package version. Local builds without a recorded commit cannot use these artifacts.
2. For images, create `deployed.json` mapping the keys `kaya`, `agent`, `postgres` and `guacd` to their independently verified full running image IDs. Omit any unverified key. Verify each running container’s platform-specific image configuration digest using your deployment tooling. Use the full `sha256:` identifier with 64 lowercase hex digits. Some engines show the multi-platform index ID in Docker inspect. For a saved single-platform image taken from that exact deployment, inspect `manifest.json` inside the archive. The `Config` path names the configuration blob. Verify its SHA-256 digest independently. Never substitute a tag, an index digest or an ID copied from the report itself.
3. Put the full Trivy vulnerability report with its package inventory in `<key>/trivy.json` and the optional CycloneDX inventory in `<key>/sbom.cdx.json`. JSON files are limited to 32 MiB each. A separately rebuilt CI image can have a different ID even at the same commit. Use a scan of the actual image in that case. CycloneDX counts require a matching image ID property. The mapping is an administrator assertion and must stay current.

## Edge Cases And Risks

- The admin router is large and mixes unrelated settings concerns.
- Site settings are stored in `RemoteManagerSetting`, which now has broader meaning than its name suggests.
- Settings that contain secrets must be encrypted before storage.
- Some test actions reach outside Kaya and remain restricted to authorised administrators with explicit validation and audit logging.
