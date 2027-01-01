# Onboarding coverage

This inventory records the current contextual-guidance review. The shared
component is `app/templates/components/guided_empty_state.html`; module pages
reuse the existing Kaya layout, buttons, permissions and theme tokens.

| Module | Guidance status | Configuration action | Canonical reference |
|---|---|---|---|
| Dashboard | Optional checklist on a new installation only. It goes away once Kaya has an asset, managed IP address, Pi-hole connection, network scan or compute host | Add your network in VLAN/IP Manager | [Dashboard module](../modules/dashboard.md) |
| Asset Manager | Shared onboarding when no records. Discovered Devices has its own when no source has found anything, with three equal choices: Network Scan, Pi-hole or adding an asset. Each link appears only for people who can use it | Add asset / review discovered device / open Network Scan / connect Pi-hole | [Asset Manager guide](asset-manager.md) |
| VLAN/IP Manager | Shared onboarding when no managed records, with three equal choices: Network Scan, Pi-hole or manual. Network Scan has its own states for no subnet (as on a new installation), turned off, never scanned, no replies, automatic scans off, and empty filters | Open Network Scan / connect Pi-hole / add managed IP | [VLAN/IP guide](vlan-ip-manager.md) |
| DNS Manager | Shared states for disabled, unconfigured and operational provider | Enable module / add provider | [DNS Manager guide](dns-manager.md) |
| Domain Manager | Existing empty state reviewed | Existing domain creation | [Domain Manager](domain-manager.md) |
| Remote Manager | Shared onboarding when no enabled hosts; operational rail preserved | Add managed IP / host | [Remote Manager guide](remote-manager.md) |
| Session Recording | Shared onboarding when no recordings; active sessions unaffected | Remote Manager recording settings | [Remote Manager guide](remote-manager.md) |
| Secret Vault | Existing setup, unlock and protected empty states retained | Existing vault setup/actions | [Secret Vault guide](secret-vault.md) |
| Secure Send | Shared onboarding when no packages; gateway state remains separate | Secure Send settings / package creation | [Secure Send guide](secure-send.md) |
| Uptime | Shared onboarding when no checks | Add managed IP / enable check | [Uptime guide](uptime.md) |
| Network Traffic | Two independent shared paths; server-rendered configuration state prevents initial flashes, and refreshes preserve established configured states | SNMPv3 or flow source settings | [Network Traffic guide](network-traffic.md) |
| Runbooks | Shared onboarding for genuinely empty or filtered views | Create runbook / template | [Runbooks guide](runbooks-and-documentation.md) |
| Documentation | Shared Runbook Manager guidance covers operational documentation | Create and organise runbooks | [Runbooks guide](runbooks-and-documentation.md) |
| Team Management | Shared onboarding when no additional users | Add/invite user | [Team guide](team-management.md) |
| Notifications | Shared filtered-empty guidance; source health remains separate | Notification preferences | [Notifications guide](notifications.md) |
| Integrations | Provider setup and health guidance retained | Existing provider settings | [Integrations guide](integrations.md) |
| Backup and Restore | Shared onboarding when no backup coverage | VM/Docker Manager / backup records | [Backup guide](backup-and-restore.md) |
| High Availability | Shared onboarding when no clusters; failover UI preserved | HA cluster wizard | [High Availability guide](high-availability.mdx) |

The remaining modules use established module-specific empty states rather than
the new component because their pages already provide creation, setup or
permission guidance. They remain candidates for incremental migration when a
future task changes their configuration flow.

## Visual acceptance contract

The shared component owns the onboarding card, heading/status separation,
responsive prerequisite and getting-started grid, checklist alignment,
actions, troubleshooting disclosure and return guidance. Its source styles
live in `frontend/content.css` and the generated asset is rebuilt with
`npm run css`; module templates must not add inline onboarding styles.

Visual review covers fresh, partially configured and fully configured states
at 1920x1080, 1280x800 and 390x844, in the available light and dark/Command
themes. The dashboard checklist is reviewed both expanded and collapsed and
must remain visually separate from dashboard widgets. Configured operational
content, outage states and diagnostics must remain visible; only genuinely
unconfigured redundant empty content may be suppressed.
