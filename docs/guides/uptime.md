# Uptime

Uptime monitors managed IP addresses for availability, response time and
packet loss. It is independent from WAN bandwidth monitoring.

## Getting started

1. Create or select a managed IP address in **VLAN/IP Manager**.
2. Open the address and enable Uptime monitoring.
3. Choose the check type, interval and thresholds appropriate for the host.
4. Return to **Monitoring → Uptime** after the first interval to review the
   current state and retained history.

The Kaya host must be able to reach the target. A failed check is operational
data, not proof that the record is unconfigured.

## Permissions and security

Viewing requires access to Uptime. Editing a check requires the existing
permission to edit the managed IP record. No monitoring credentials are
displayed by the Uptime page.

## Troubleshooting

Confirm the IP is managed, the check is enabled, the target is reachable from
the Kaya host and the configured interval has elapsed. Use the check status
and last-observation time to distinguish an outage from a check that has never
run.
