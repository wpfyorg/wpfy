<img src=".github/assets/wpfy-logo.png" alt="wpfy" width="144" />

# WPFY

WPFY is a self-hosted **WordPress control panel and CLI** for Ubuntu servers. Create sites, issue HTTPS certificates, run WP-CLI, and schedule backups from your own VPS.

Each site gets its own **Docker Compose project**, PHP version, database, files, and private network. You can upgrade PHP on a staging site without changing the store next door.

### [Install with Cloudflare →](https://wpfy.org/install/)

Run WPFY on your own Ubuntu 24.04 VPS with the pinned v1.0.0 installer. Cloudflare DNS is optional (and required for wildcard SSL); the Cloudflare control-plane agent is an invitation-only preview — not hosted WordPress and not a one-click deploy.

[Install WPFY](#quick-start) · [Open the panel](#the-panel) · [CLI commands](#commands) · [Releases](https://github.com/wpfyorg/wpfy/releases)

<table>
  <tr>
    <td align="center"><a href=".github/assets/wpfy-login.png"><img src=".github/assets/wpfy-login.png" alt="Sign in to the local WPFY panel" width="320"></a><br>Sign in</td>
    <td align="center"><a href=".github/assets/wpfy-sites.png"><img src=".github/assets/wpfy-sites.png" alt="WordPress and static sites with PHP versions and backup status" width="320"></a><br>Sites</td>
    <td align="center"><a href=".github/assets/wpfy-create.png"><img src=".github/assets/wpfy-create.png" alt="Choose a domain, PHP version, TLS, cache, and SFTP options" width="320"></a><br>Create a site</td>
  </tr>
  <tr>
    <td align="center"><a href=".github/assets/wpfy-backup.png"><img src=".github/assets/wpfy-backup.png" alt="Configure S3-compatible storage, schedules, and retention" width="320"></a><br>Remote backups</td>
    <td align="center"><a href=".github/assets/wpfy-users.png"><img src=".github/assets/wpfy-users.png" alt="Administrator and site manager accounts with site assignments" width="320"></a><br>Users and roles</td>
    <td align="center"><a href=".github/assets/wpfy-events.png"><img src=".github/assets/wpfy-events.png" alt="Filter recent sign-ins and site operations by outcome" width="320"></a><br>Event history</td>
  </tr>
</table>

*Local panel with demo sites. The demo runs without Docker, so sites appear as degraded. Click any screenshot to enlarge it.*

## Quick start

Start with a **fresh Ubuntu 24.04 VPS** and sudo access. Point your domain’s A record at the server. If you publish an AAAA record, it must reach the same server over IPv6. Allow inbound HTTP and HTTPS on ports 80 and 443.

### 1. Install WPFY

Review the installer before running it. This command pins [v1.0.0](https://github.com/wpfyorg/wpfy/releases/tag/v1.0.0) and checks the source archive against the SHA-256 published with that release.

```bash
curl -fsSLO https://raw.githubusercontent.com/wpfyorg/wpfy/v1.0.0/install.sh
less install.sh

sudo WPFY_REF=v1.0.0 \
  WPFY_SOURCE_SHA256=df97207db347d03cc1d93348297419af4e08de32f7679685085cc5b61d83693a \
  bash install.sh
```

The installer sets up Docker Engine, Docker Compose, and the WPFY CLI. For a preview, add `--dry-run` after `install.sh`. Installation logs go to `/var/log/wpfy/install.log`.

### 2. Create your first WordPress site

Replace `example.com` and the contact email below. Set the Let’s Encrypt contact **before** starting the shared proxy.

```bash
wpfy stack acme-email admin@example.com
wpfy stack install --nginx --php 8.3 --mariadb --wpcli
wpfy site create example.com --wp --php 8.3 --email admin@example.com -le
wpfy site status example.com
```

Save the administrator credentials, then open `https://example.com/wp-admin/`. If DNS is still propagating, omit `-le` and run `wpfy site ssl example.com --letsencrypt` later.

## Install with Cloudflare

Follow the step-by-step guide at **[wpfy.org/install/](https://wpfy.org/install/)**. It covers three clearly separated routes:

- **Stable (v1.0.0):** the pinned installer above on a fresh Ubuntu 24.04 VPS. Cloudflare is not required.
- **Cloudflare DNS for WordPress (optional):** point your domain at your VPS through Cloudflare, proxied or DNS-only. Wildcard Let’s Encrypt certificates require Cloudflare DNS and `wpfy dns cloudflare` credentials.
- **Cloudflare control-plane agent (Preview, invite only):** the public repository on `main` contains the outbound VPS agent, not the Worker dashboard. Enrollment requires an agent-capable installation and an administrator invitation to an existing dashboard. There is no public one-click deploy, and Cloudflare does not host WordPress.

See the [WPFY docs](https://docs.wpfy.org/) for command reference.

## The panel

**One VPS:** Use the built-in web panel. It runs on the server and needs no Cloudflare account.

**Multiple VPSs:** The optional Cloudflare dashboard uses Workers and D1. Each enrolled server polls over outbound HTTPS, so you don’t need to expose a management port. WordPress traffic still goes to your VPS.

<details>
<summary><strong>Open the local panel over SSH</strong></summary>

From your workstation, connect to the server and forward the panel port:

```bash
ssh -L 8642:127.0.0.1:8642 user@your-server
```

In that SSH session, run:

```bash
wpfy panel --local
```

Open the local URL printed by WPFY and keep the SSH session open. Treat setup links and tokens like passwords. For repeat access, create a named administrator account and enable TOTP.

To publish the panel on a domain, use `wpfy panel expose`. It checks DNS, named-user authentication, and TOTP enrollment before publishing. The `--no-domain` option uses a self-signed certificate; prefer the SSH tunnel for temporary access.

</details>

<details>
<summary><strong>Connect a VPS to an existing Cloudflare dashboard</strong> · Preview</summary>

The agent is available on `main`, **not in the v1.0.0 installer above**. This public repository contains the VPS agent, not the Worker dashboard. You need an agent-capable installation and an administrator invitation from an existing dashboard.

1. Choose **Add server** in the dashboard and copy the server ID and single-use enrollment token.
2. Run the enrollment command shown there using the Python environment that contains WPFY. Enter the token at the prompt, not on the command line.
3. Run one poll and check that the server and its sites appear in the dashboard.

```bash
python3 -m wpfy.agent enroll --url https://panel.example.com --server-id SERVER_UUID
python3 -m wpfy.agent run --once
```

For continuous polling, run `python3 -m wpfy.agent run` under a service manager. Health checks are enabled by default. Other operations require explicit permission on the VPS. The local CLI and running sites remain available if the dashboard is offline.

</details>

## Features

<details>
<summary><strong>WordPress, PHP, and caching</strong></summary>

| Feature | What you can do |
| --- | --- |
| Sites | Create WordPress, multisite, PHP, or static sites. |
| PHP | Choose PHP per site and tune PHP-FPM without changing other sites. |
| Cache | Enable Redis object caching or FastCGI page caching and purge a single site’s cache. |
| WordPress | Run WP-CLI inside the site, manage cron jobs, and inspect logs. |
| HTTPS | Request and renew Let’s Encrypt certificates. Wildcard certificates require Cloudflare DNS. |

</details>

<details>
<summary><strong>Backups, restores, and storage</strong></summary>

WPFY verifies local archives before publishing them. Archives include site files, configuration, and a database dump when the database is running. Check that the database is healthy before relying on a backup.

- Schedule backups with a systemd timer and set retention rules.
- Copy archives to S3-compatible storage using named profiles.
- Restore a selected archive or the latest backup. Restore validates archive members and available disk space before changing the site.
- Back up shared Traefik and certificate state separately with `wpfy backup-edge`.

</details>

<details>
<summary><strong>Accounts, security, and server operations</strong></summary>

| Feature | What you can do |
| --- | --- |
| Panel access | Assign administrators or site managers, restrict managers to selected sites, and enable TOTP. |
| Files | Manage site files and enable per-site SFTP access. |
| Firewall | Apply UFW presets with SSH lockout checks and use fail2ban for container traffic. |
| Diagnostics | Inspect service health, runtime logs, and the history of panel operations. |
| SMTP | Configure mail transport and send a test message. Automatic failure alerts are not included. |

</details>

## Commands

| Task | Command |
| --- | --- |
| List sites | `wpfy site list` |
| Inspect a site | `wpfy site status example.com` |
| Check a certificate | `wpfy site ssl example.com --status` |
| List WordPress plugins | `wpfy wp example.com plugin list` |
| Back up a site | `wpfy backup example.com` |
| Restore the latest backup | `wpfy restore example.com --latest` |
| Follow Nginx logs | `wpfy log show example.com --nginx -f` |
| Diagnose a site | `wpfy debug example.com` |

Run `wpfy --help` for all commands or `wpfy <command> --help` for examples.

<details>
<summary><strong>Updates and rollback</strong></summary>

The updater checks signed GitHub release manifests and wheels against `/etc/wpfy/update_trust.gpg`. It does not install updates from a branch or PyPI.

```bash
wpfy update              # Inspect local state
wpfy update --check      # Check for a signed release
wpfy update --apply --yes
```

Use `wpfy update --rollback` to return to the previous installation. This does not restore site data.

</details>

## How it works

Traefik routes each domain to its site’s Nginx container. Only that web container joins the shared routing network. MariaDB and optional Redis stay on the site’s private network. Each site has its own Unix user, credentials, and writable files.

**Use WPFY for sites you trust.** Anyone with Docker daemon or host-level access can cross site boundaries. WPFY is not designed for mutually untrusted tenants and has not had an independent security audit or penetration test.

<details>
<summary><strong>Limitations and release validation</strong></summary>

The [v1.0.0 release notes](https://github.com/wpfyorg/wpfy/releases/tag/v1.0.0) describe live testing on Ubuntu 24.04. Gaps include real-provider S3 testing, authentication under distributed load, external IPv4 bans, refusal of an IPv4-only edge network on Docker 29.7.2, and the domainless panel on dual-stack hosts.

WPFY does not migrate an existing host-installed WordPress stack. phpMyAdmin, Adminer, and Composer helpers only pull images. The preview agent and the local panel do not have identical capabilities.

</details>

## Contributing

[Contributing guide](CONTRIBUTING.md) · [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md) · [Report a bug](https://github.com/wpfyorg/wpfy/issues/new?template=bug_report.md)

Redact credentials, IP addresses, domains, and `.env` contents from public reports. For vulnerabilities, follow the [security policy](SECURITY.md) and [report privately](https://github.com/wpfyorg/wpfy/security/advisories/new).

Licensed under [AGPL-3.0-only](LICENSE).
