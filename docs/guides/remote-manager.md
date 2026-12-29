# Remote Manager

Remote Manager provides browser-based SSH, RDP and VNC sessions for enabled
hosts. It uses Kaya's existing managed IP records and the internal Guacamole
bridge where required.

## Getting started

1. Create or select a managed IP address.
2. Add a remote host from **Remote Manager** and choose SSH, RDP or VNC.
3. Configure only the permissions and credentials required for that host.
4. Save the host, then open it from the host rail to start a session.

The Kaya host must be able to reach the target. RDP certificate trust and
recording administration require the existing administrator permissions.

When hosts exist but no session is open, use the host rail to choose one; the
console remains available for active sessions and is not replaced by setup
guidance.

## Recordings

Administrators can play recordings and download them. If the page says that MP4 export is
off, the Docker host's Linux kernel is older than 6.2 or does not have Landlock turned on.
Check the version with `uname -r`. You can still play recordings and download them as WebM,
which opens in a browser and most video players.

See the [Remote Manager module reference](../modules/remote-manager.md) for
protocol details, permissions and certificate handling.
