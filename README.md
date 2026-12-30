<div align="center">

<img src="https://github.com/user-attachments/assets/736dd838-34db-4d04-8efd-199163182edb" alt="Kaya Logo" width="150"/>

# Kaya

## Your Infrastructure. Your Home.

An open-source, self-hosted infrastructure management platform built for homelabs and people who want complete control of their infrastructure.

![GitHub release](https://img.shields.io/github/v/release/antybubbs/kaya)
![License](https://img.shields.io/github/license/antybubbs/kaya)
![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?logo=docker&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)
![Tailwind CSS](https://img.shields.io/badge/Tailwind_CSS-4.1.18-06B6D4?logo=tailwindcss&logoColor=white)

[Website](https://www.kaya-app.uk) · [Releases](https://github.com/antybubbs/kaya/releases) · [Report a Bug](https://github.com/antybubbs/kaya/issues) · [Documentation](docs/)

⭐ If you find Kaya useful, please consider giving the project a star! ⭐

</div>

---

# Welcome Home

Let's be honest, homelab infrastructure never stays small. I am definitely guilty of this.

A Raspberry Pi becomes a server. One Docker container becomes twenty. A virtual machine becomes a cluster. Before long, we are juggling IP addresses, documentation, credentials, licences, runbooks and bookmarks across half a dozen different places, all while trying to keep our end users (family and friends) happy!

**Kaya brings it all together.**

Kaya is a self-hosted infrastructure management and operations platform that brings monitoring, networking, asset management, documentation, remote access and security together in one place.

Whether you are managing your own homelab, a small business environment or customer infrastructure, Kaya gives you a central place to organise and manage it.

I originally created Kaya to manage my own homelab and continue to use it myself. This repository is where I manage the project, share updates and hopefully build something that others find genuinely useful.

Use it, don't use it. It's entirely up to you really (but it is quite cool if I do say so myself).

---

# A New Chapter for Kaya

Version 0.40.0 marks a significant milestone in the development of Kaya.

A considerable amount of work has gone into rebuilding and consolidating the user interface, improving consistency across the application and establishing a stronger foundation for future development.

The updated interface uses Tailwind CSS v4.1.18 and introduces a consistent design across Kaya's modules.

This is more than just a visual refresh. It is about getting the foundations right, reducing technical debt and creating a platform that can continue to grow.

I genuinely feel that this is the start of a great future for Kaya, and I am really excited about what comes next.

## Command Theme

<!-- INSERT COMMAND THEME SCREENSHOT HERE -->

## Light Ops Theme

<!-- INSERT LIGHT OPS THEME SCREENSHOT HERE -->

## Monitor Mode

<!-- INSERT MONITOR MODE SCREENSHOT HERE -->

More screenshots are available on the [Kaya website](https://www.kaya-app.uk/screenshots).

---

# Our Supporters

[<img width="289" height="67" alt="Aikido Security" src="https://github.com/user-attachments/assets/c9563e0e-b9bb-4e96-b33a-a8cabaccba1d" />](https://www.aikido.dev/)

Thank you to those who help support the ongoing development of Kaya.

---

# What Can Kaya Do?

Kaya is more than a homelab inventory or monitoring dashboard. It brings together the infrastructure tools and information that would otherwise be scattered across spreadsheets, bookmarks, terminals and separate applications.

## 🖥️ Infrastructure & Asset Management

- Hardware Asset Manager
- Network device discovery
- MAC address-based asset identification
- DHCP lease tracking
- Historical IP address assignments
- Asset hostname management
- Rack Manager
- Domain Manager
- Licence Manager
- Custom fields and categories

## 🌐 Networking

- IP Address Management (IPAM)
- VLAN management
- Managed IP address records
- Network discovery
- On-demand Ping testing
- DNS Manager
- Pi-hole integration
- DNS analytics
- DHCP client tracking and history

## 📊 Monitoring

- Central infrastructure dashboard
- Docker monitoring
- Proxmox monitoring
- Uptime monitoring
- WAN and IP availability monitoring
- Latency and packet loss monitoring
- Historical performance data
- Outage history
- Live alerts
- Dedicated Monitor Mode for wallboard displays

## 🔐 Remote Manager

Access your infrastructure directly from your browser without constantly switching between separate remote access applications.

- Browser-based SSH sessions
- Browser-based RDP sessions
- Multiple session tabs
- Split-screen console
- Session recording
- Host organisation
- Role-based access permissions
- RDP certificate trust management
- Apache Guacamole integration

## 📚 Documentation & Runbooks

Keep infrastructure documentation alongside the systems it relates to.

- Runbook Manager
- Markdown editor
- Image uploads
- Search
- Version history
- Centralised infrastructure documentation

## 🛡️ Security & Access Management

- Secret Vault
- Secure Send
- Multi-factor authentication (MFA)
- OpenID Connect (OIDC)
- Single sign-on (SSO)
- Role-based access control
- Module-level permissions
- Audit logging
- Encryption of sensitive stored data
- Trusted host configuration
- Configurable HTTPS security headers

## 💾 Backup & Recovery

- Backup Manager
- Backup agent integration
- PostgreSQL backup and recovery tooling
- Database migration tooling
- Legacy SQLite migration support

Kaya's Backup Manager does not replace operational backups of the Kaya installation itself. Please refer to the deployment documentation for guidance on protecting Kaya's database, runtime secrets and persistent files.

## 🔔 Notifications

- In-application notification centre
- Optional PWA Web Push notifications
- User-controlled push notification permissions
- SMTP configuration

Web Push is disabled until an administrator configures VAPID keys and a user grants notification permission on their device.

See the [Notification Documentation](docs/notifications.md) for configuration and troubleshooting.

## ⚙️ Administration

- User management
- Role-based permissions
- Module-level access controls
- Site Administration
- Security configuration
- Custom fields
- Categories
- SMTP configuration
- Database health information

---

# Experimental & Development Features

Kaya continues to evolve, and some functionality is still under active development.

## High Availability (Beta)

High Availability remains an area of ongoing development.

It should be treated as beta functionality rather than a replacement for a properly tested backup and disaster recovery strategy.

New or experimental functionality available on development branches may not be included in the current stable release.

For production installations, please use an officially published release.

---

# Quick Start

Kaya is designed to be straightforward to install using Docker Compose.

## Prerequisites

- Docker Engine
- Docker Compose v2
- Sufficient persistent storage for the database, uploads and recordings

For a new production installation, use the release-aware installer:

```bash
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
  https://raw.githubusercontent.com/antybubbs/kaya/main/install-kaya.sh | bash
```

The installer selects the latest stable release, downloads the matching
Compose files, creates the required secret and validates the stack before
starting it. Pin an exact release with `KAYA_VERSION=vX.Y.Z` or by passing the
tag as the installer argument.

Already have Kaya? See [Upgrading Kaya](#upgrading-kaya).

For development from a checkout, clone the repository and configure an exact
`KAYA_VERSION` in `.env` before starting Compose:

PostgreSQL and Guacamole's guacd service are included in the default Docker
Compose deployment. You do not need to install them separately.

## 1. Clone the Repository

```bash
git clone https://github.com/antybubbs/kaya.git
cd kaya
cp .env.example .env
```

## 2. Select a Release

Choose a published stable release from the [Releases page](https://github.com/antybubbs/kaya/releases).

Check out the corresponding release tag and create a `.env` file alongside `docker-compose.yml` with the matching image tag.

For example, v0.40.1:

```env
KAYA_VERSION=v0.40.1
```

For production installations, I recommend using an explicit release tag rather than an unpinned development image.

## 3. Start Kaya

```bash
docker compose up -d
```

The default deployment includes:

- Kaya application
- PostgreSQL password initialisation
- PostgreSQL 16.16
- Secure Send Gateway
- Flow Collector
- Apache Guacamole (guacd)

PostgreSQL credentials are generated automatically and preserved across restarts.

The PostgreSQL database is connected through the private Docker Compose network and is not exposed directly on host port 5432.

## 4. Complete Initial Setup

Open your browser:

```text
http://SERVER-IP:8080/setup
```

Retrieve the one-time setup token from the Kaya container logs:
The default stack uses PostgreSQL 16.16 on a private Compose network and
accepts the hostname or IP address you use to reach it, whether that is direct
Docker port access or a reverse proxy such as NetBird.

```bash
docker compose logs kaya
```

Enter the setup token and follow the setup wizard to create your initial administrator account.

## 5. Configure Your Installation

After signing in, head to:

**System Settings → Site Administration**

From here, you can configure your installation, including:

- Security settings
- Trusted hostnames
- User permissions
- Authentication
- SMTP
- Notifications
- Remote Manager

My suggestion is to get Kaya up and running first, then spend some time going through the Site Administration settings to make sure everything is configured for your environment.

For additional configuration options, see the [Deployment Guide](docs/deployment.md).

---

# Upgrading Kaya

Use Kaya's upgrade script to move an existing installation to the latest stable release. On the server that runs Kaya:

```bash
(
  set -e
  api=https://api.github.com/repos/antybubbs/kaya
  file="$(mktemp)"; trap 'rm -f "$file"' EXIT
  get() { curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 "$@"; }
  record="$(get "$api/contents/upgrade-kaya.sh?ref=main")"
  id="$(printf '%s' "$record" | python3 -c 'import json, sys; print(json.load(sys.stdin)["sha"])')"
  get -H 'Accept: application/vnd.github.raw+json' "$api/git/blobs/$id" -o "$file"
  [ "$({ printf 'blob %s\0' "$(wc -c < "$file")"; cat "$file"; } | sha1sum | cut -d ' ' -f 1)" = "$id" ] ||
    { echo "The download does not match GitHub's record. Nothing was run." >&2; exit 1; }
  bash -n "$file"
  sudo APP_DIR=/opt/kaya bash "$file"
)
```

Copy the whole block. It downloads the upgrade script to a temporary file and compares it with GitHub's record of that file. Only if everything matches does it use `sudo` to start the upgrade. Otherwise it stops, and nothing on your server changes.

`/opt/kaya` is the standard location. Change it in the `sudo` line if you installed Kaya elsewhere, for example to `APP_DIR=/home/homelab`.

- **Use this command every time.** It fetches the upgrade script that belongs to the release you are moving to. Don't run a copy of `upgrade-kaya.sh` that you saved earlier, because it may lack newer checks.
- **You don't need to update components yourself.** Each Kaya release includes tested versions of PostgreSQL, guacd and Kaya's other dependencies. The script updates the recognised versions in your setup.
- **Your data and settings are kept,** including your `.env` file and your own Compose changes. If the script finds a setup it doesn't recognise, it stops without changing it.
- **The script checks and backs up first.** It saves the database, your settings and Kaya's encryption key. Uploads and recordings stay in place, but copy them yourself if you want a full backup.
- **Want to look first?** Add `--check` to the end of the `sudo` line to see what would happen without changing anything.

Kaya is briefly unavailable while it restarts. Afterwards, check the version under **System Settings → About Kaya**.

Kaya runs on standard Docker Compose, but you don't need to edit Compose files or image versions to upgrade.

Did the script stop, or is your version older than v0.28.0? See the [upgrade guide](docs/deployment.md#installation-and-upgrade), which also covers rollback and [DEV builds](docs/deployment.md#upgrade-a-dev-installation).

---

# Database

Kaya uses PostgreSQL as its supported production database.

The default Docker Compose stack currently uses:

- PostgreSQL 16.16
- Automatically generated database credentials
- Persistent Docker volumes
- A private Docker Compose network
- Managed database schema migrations

PostgreSQL is the authoritative production database. Kaya does not silently fall back to SQLite if PostgreSQL becomes unavailable.

## Existing SQLite Installations

If you are upgrading an older Kaya installation that uses SQLite, please follow the documented migration procedure before starting the new production deployment.

Do not delete your existing SQLite database or data directory.

[SQLite to PostgreSQL Migration Guide](docs/deployment.md#existing-sqlite-to-postgresql-upgrade)

---

# Persistent Data & Backups

The default Docker Compose deployment uses the following persistent storage:

| Path / Volume | Purpose |
|---|---|
| `./data` | Application data, runtime secrets and retained migration artifacts |
| `./uploads` | User-uploaded files |
| `./data/remote-recordings` | Remote session recordings |
| `kaya_postgres_data` | PostgreSQL production database volume |
| `./data/.runtime.env` | Persisted application runtime secrets |
| `./data/secrets/postgres_password` | Persistent PostgreSQL credentials |
| `./postgres-backups` | Default PostgreSQL backup directory |

Back up your installation regularly, including the PostgreSQL database, runtime secrets, uploads and session recordings.

Losing your encryption keys or database credentials may prevent you from recovering existing data.

Use a PostgreSQL-aware backup method and regularly test your recovery process. Copying a running PostgreSQL data directory is not a substitute for a verified database backup.

Never delete the PostgreSQL volume as part of a routine update.

See the [Deployment & Backup Guide](docs/deployment.md) for further information.

---

# Updating Kaya

Before updating:

1. Read the release notes.
2. Create a verified backup.
3. Preserve your application data and runtime secrets.
4. Check out the intended release configuration.
5. Update `KAYA_VERSION` to the intended released version.

Then run:

```bash
docker compose pull
docker compose up -d
```

Kaya handles supported application database migrations during startup.

PostgreSQL major-version migrations and legacy SQLite migrations are separate operations and must follow their respective documented procedures.

If you are upgrading following a UI or theme update, you may need to perform a hard browser refresh to clear previously cached stylesheets.

---

# Reverse Proxy

Kaya can be deployed behind a reverse proxy, including:

- Nginx
- Nginx Proxy Manager
- Caddy
- Traefik
- NetBird
- Cloudflare Tunnel

Common application environment settings include:

```env
BASE_URL=https://kaya.example.com
ALLOWED_HOSTS=kaya.example.com
SESSION_COOKIE_SECURE=true
FORWARDED_ALLOW_IPS=172.20.0.5
```

These values are examples and must be adapted to your environment. Ensure application settings are passed into the Kaya container through your deployment configuration.

`FORWARDED_ALLOW_IPS` should contain only the IP addresses or trusted network ranges of reverse proxies that connect directly to Kaya.

Do not use a wildcard or trust an entire network unnecessarily.

`ALLOWED_HOSTS` controls which hostnames Kaya accepts, while `FORWARDED_ALLOW_IPS` controls which proxies can supply trusted forwarding headers.

For internet-facing deployments, I strongly recommend using HTTPS, trusted-host validation and appropriate authentication controls.

Enable HSTS only after confirming that HTTPS is working correctly.

See the [Reverse Proxy Documentation](docs/deployment.md#reverse-proxies-and-real-client-ips) for detailed guidance.

---

# Architecture

Kaya is designed to be self-hosted, with its application and supporting services managed through Docker Compose.

```text
                         Browser
                            │
                   Optional Reverse Proxy
                            │
                           Kaya
                            │
       ┌────────────┬───────┴────────┬──────────────┐
       │            │                │              │
   PostgreSQL   File Storage    Remote Access   Secure Send
       │            │                │              │
   Persistent    Uploads &        Guacamole       Gateway
    Database     Recordings       SSH / RDP
```

## Built With

Kaya makes use of several fantastic open-source technologies.

| Technology | Purpose |
|---|---|
| Python 3.12 | Application runtime |
| FastAPI | Web application and API |
| PostgreSQL 16 | Production database |
| SQLAlchemy | Database access |
| Alembic | Database schema migrations |
| Tailwind CSS v4.1.18 | User interface and styling |
| Lucide | Interface icons |
| JavaScript | Browser-side functionality |
| Node.js | Supporting services and frontend tooling |
| Apache Guacamole | Browser-based remote access |
| Docker & Docker Compose | Deployment and service orchestration |

---

# Security

Security is an important part of Kaya's development.

Kaya includes authentication, granular permissions, encryption of sensitive stored data, audit logging and configurable deployment security controls.

The project also uses automated security and dependency checks as part of its development process.

However, no application can guarantee complete security. Administrators remain responsible for properly configuring, updating and protecting their installations.

For security-related concerns, please refer to the project's security documentation.

- [Security Documentation](docs/security.md)
- [Security Engineering Standards](SECURITY_ENGINEERING.md)

Please avoid including credentials, tokens, encryption keys or other sensitive information when reporting issues.

---

# Contributing

Kaya is an open-source project, and feedback is always welcome.

Whether you are reporting a bug, suggesting an improvement or contributing code, your input helps shape the future of the project.

- [Report a Bug](https://github.com/antybubbs/kaya/issues)
- [Suggest a Feature](https://github.com/antybubbs/kaya/issues)
- [View Contribution Guidelines](https://github.com/antybubbs/kaya?tab=contributing-ov-file)
- [View Releases](https://github.com/antybubbs/kaya/releases)

I use Kaya in my own homelab, so a lot of the features and improvements come from real problems that I have encountered while managing my own infrastructure.

It is really useful hearing how other people use Kaya and what challenges they are facing.

---

# Acknowledgements

Kaya would not be possible without the fantastic work of the wider open-source community.

Special thanks to the maintainers and contributors of:

- [Python](https://www.python.org/)
- [FastAPI](https://fastapi.tiangolo.com/)
- [PostgreSQL](https://www.postgresql.org/)
- [SQLAlchemy](https://www.sqlalchemy.org/)
- [Alembic](https://alembic.sqlalchemy.org/)
- [Tailwind CSS](https://tailwindcss.com/)
- [Lucide Icons](https://lucide.dev/)
- [Apache Guacamole](https://guacamole.apache.org/)
- [Pi-hole](https://pi-hole.net/)

And of course, everyone who has taken the time to use, test and provide feedback on Kaya.

---

# Why "Kaya"?

*Kaya* means **home** in several Southern African languages.

It reflects the philosophy behind the project. Our infrastructure should feel organised, trusted and completely under our own control.

I am originally from South Africa and wanted something that would remind me of home.

Hence the name, Kaya. :-)

**Your Infrastructure. Your Home.**

---

# Licence

Kaya is free and open-source software released under the MIT Licence.

You are welcome to use, modify and contribute to Kaya in accordance with the terms of the licence.

See the [LICENSE](LICENSE) file for full details. Third-party components keep their own licences, listed in the [third-party notices](THIRD_PARTY_NOTICES.md).

---

# Support the Project

If you like what you see, please consider giving Kaya a star on GitHub.

If you would like to support the ongoing development of Kaya, you can also [buy me a coffee](https://buymeacoffee.com/antybubbs). It helps towards hosting, licensing and other costs associated with maintaining the project.

Please don't feel obligated. I am just happy if you enjoy using Kaya as much as I enjoy creating it!

[<img width="75" height="75" alt="Buy Me a Coffee" src="https://github.com/user-attachments/assets/51ffe46d-5c43-49a2-aa28-8e45476804bf" />](https://buymeacoffee.com/antybubbs)

Thank you for all your support.

Anthony

---

<div align="center">

**Kaya | Your Infrastructure. Your Home.**

Made for homelabs. Built from experience.

[Website](https://www.kaya-app.uk) · [GitHub](https://github.com/antybubbs/kaya)

</div>
