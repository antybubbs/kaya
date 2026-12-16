# Backup and Restore

Backup Manager reports supported Proxmox and Docker backup activity and
retains manual backup records. It is an operational view and does not replace
the native backup system of a provider.

## Getting started

1. Connect the supported host or Docker Agent in VM/Docker Manager.
2. Configure the approved backup policy and storage target.
3. Run a backup and confirm a successful result is visible in Backup Manager.
4. Test restoration into an appropriate disposable target before relying on a
   recovery plan.

Keep the Kaya encryption key with protected database and volume backups.
Never treat a healthy agent connection as proof that a restore has been
verified.
