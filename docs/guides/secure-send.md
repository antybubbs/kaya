# Secure Send

Secure Send creates temporary encrypted deliveries for files and secure
notes. The main Kaya application remains private; the separate
`secure-send-gateway` serves recipient unlock and download pages.

```mermaid
flowchart LR
  kaya[Private Kaya management application] -->|internal application communication| gateway[Secure Send recipient gateway]
  gateway --> proxy[Dedicated reverse proxy and HTTPS]
  proxy --> recipient[External recipient]
```

## Getting started

1. In **System Settings → Site Administration → Secure Send**, set the
   recipient-facing base URL.
2. Publish that hostname through a reverse proxy to the gateway port
   `${KAYA_SECURE_SEND_PORT:-8999}`.
3. Use HTTPS and ensure the proxy does not record full bearer-token paths.
4. Validate the recipient URL from the intended network.
5. Open **Security → Secure Send**, create a package and complete a test
   unlock as the recipient.

A healthy gateway container only proves that the local service is running. It
   does not prove DNS, proxy routing, HTTPS or external reachability.

Do not expose the main Kaya management interface to the internet merely to
make Secure Send available. The gateway is deliberately a separate,
recipient-facing surface.

## Recovery

Back up the application encryption key with the database and data volume.
Without the original key, encrypted package content cannot be recovered.
See [the Secure Send module reference](../modules/secure-send.md) for the
security model and lifecycle details.
