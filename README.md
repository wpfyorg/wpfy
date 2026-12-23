<img src=".github/assets/wpfy-logo.png" alt="wpfy" width="144" />

# WPFY

WPFY is a self-hosted **WordPress control panel and CLI**. Deploy the panel to your Cloudflare account and connect one or more Ubuntu servers. Each WordPress site runs in its own Docker Compose project on your VPS.

[![Install with Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/wpfyorg/wpfy/tree/main/cloudflare)

**[Install with Cloudflare →](https://deploy.workers.cloudflare.com/?url=https://github.com/wpfyorg/wpfy/tree/main/cloudflare)** · [Setup guide](https://wpfy.org/install/) · [CLI commands](#commands) · [Releases](https://github.com/wpfyorg/wpfy/releases)

## Quick start

### 1. Deploy the panel

The button opens Cloudflare’s deployment wizard. Sign in, connect GitHub, and choose a Worker and a **new** D1 database. Set **`PANEL_PASSWORD`** as a secret. Generate a unique password with `openssl rand -hex 32` and save it in your password manager.

Keep the default deploy command. Cloudflare provisions D1, applies the migrations, and publishes the dashboard. Open the HTTPS Workers URL and sign in as **`admin`** with that password. For multi-user access and MFA, see [Cloudflare Access setup](cloudflare/README.md).

### 2. Install the VPS runtime and agent

Use a fresh Ubuntu 24.04 VPS with sudo and Git. The agent is included on `main`, **not** in the older v1.0.0 release. Review the source before running the installer.

```bash
git clone https://github.com/wpfyorg/wpfy.git
cd wpfy
less wpfy
sudo bash ./wpfy
wpfy stack acme-email admin@example.com
wpfy stack install --nginx --php 8.3 --mariadb --wpcli
```

Replace the email with your Let's Encrypt contact. The VPS runs Docker and the agent, not a second dashboard.

### 3. Connect your VPS

Choose **Add server** in the panel and run the command it generates on your VPS. Enter the one-time token at the prompt. Then start the agent:

```bash
sudo /opt/wpfy/venv/bin/python -m wpfy.agent run
```

Keep the agent running under a service manager for continuous polling. It connects outbound over HTTPS and defaults to health checks only. [Enable additional operations locally](cloudflare/README.md#connect-a-vps).

### 4. Create a WordPress site

Point your domain at the server, allow inbound HTTP and HTTPS, and replace the example domain and address below. If you publish an AAAA record, it must reach the same server over IPv6.

```bash
wpfy site create example.com --wp --php 8.3 --email admin@example.com -le
wpfy site status example.com
```

Save the administrator credentials and open `https://example.com/wp-admin/`. Site traffic goes to your VPS. Your sites and CLI keep working if the panel is offline.

## The panel

New installations use [Cloudflare Workers and D1](cloudflare/README.md). Hosting the web panel on a VPS is **deprecated**. Existing local installations are not removed. Verify agent enrollment before retiring a legacy service.

<details>
<summary>Legacy VPS panel screenshots (demo data)</summary>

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

WPFY does not migrate an existing host-installed WordPress stack. phpMyAdmin, Adminer, and Composer helpers only pull images. The agent and the legacy local panel do not have identical capabilities.

</details>

## Contributing

[Contributing guide](CONTRIBUTING.md) · [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md) · [Report a bug](https://github.com/wpfyorg/wpfy/issues/new?template=bug_report.md)

Redact credentials, IP addresses, domains, and `.env` contents from public reports. For vulnerabilities, follow the [security policy](SECURITY.md) and [report privately](https://github.com/wpfyorg/wpfy/security/advisories/new).

Licensed under [AGPL-3.0-only](LICENSE).
