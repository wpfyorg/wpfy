<p align="center">
  <strong>wpfy</strong><br>
  Docker-first WordPress VPS installer and server-management CLI
</p>

<p align="center">
  One Docker Compose stack per site — its own runtime, files, database, credentials, network, and Unix user — behind one shared Traefik edge, driven by one CLI and a loopback control panel.
</p>

<p align="center">
  <a href="https://github.com/wpfyorg/wpfy/releases/tag/v1.0.0"><img src="https://img.shields.io/github/v/release/wpfyorg/wpfy?display_name=tag&sort=semver" alt="Current release: v1.0.0"></a>
  <a href="https://github.com/wpfyorg/wpfy/blob/main/pyproject.toml"><img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white" alt="Python 3.10 or later"></a>
  <a href="https://github.com/wpfyorg/wpfy/blob/main/LICENSE"><img src="https://img.shields.io/github/license/wpfyorg/wpfy" alt="AGPL-3.0-only license"></a>
  <a href="https://docs.docker.com/compose/"><img src="https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white" alt="Uses Docker Compose"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#commands">Commands</a> ·
  <a href="#safety-model">Safety model</a> ·
  <a href="#limitations">Limitations</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

![wpfy control panel showing a sanitized local demonstration site](.github/assets/wpfy-panel-overview.jpg)

> [!WARNING]
> `v1.0.0` is the first stable release, not a claim that every path has been exercised. It was validated live on clean Ubuntu 24.04 hosts, and five paths remain unproven — see [Limitations](#limitations). wpfy has **not** had an independent security audit or penetration test. Start on a fresh or disposable VPS.

## Why wpfy

The unreleased [Cloudflare control plane](docs/CLOUDFLARE_CONTROL_PLANE.md) adds
multi-server enrollment, inventory, health checks, and locally opted-in runtime
jobs through outbound HTTPS agents. It targets Workers Free and D1; live
deployment acceptance and full remote panel parity remain pending.

Most WordPress managers install Nginx, PHP, and MariaDB on the host itself, so every version bump, cleanup, and failure becomes a host-wide problem.

wpfy gives each site its own Docker Compose project — Nginx, PHP-FPM, MariaDB, optional Redis, files, credentials, private network. A shared Traefik edge handles routing and TLS. One CLI handles creation, SSL, backups, restores, diagnostics, SFTP, WP-CLI, and runtime control.

Built for developers and administrators running their own Ubuntu VPS. Not a fit for hosting mutually untrusted tenants.

| Area | What you get |
|---|---|
| Site lifecycle | Create WordPress or static sites, inspect, update, remove with confirmation. |
| Runtime | One Compose project per site, PHP `7.4`–`8.4` per site, optional Redis, targeted Compose controls. |
| TLS and DNS | Let's Encrypt via Traefik, DNS/IP preflight before issuance, Cloudflare detection and DNS wildcard certs. |
| Backups | Verified local archives, explicit restore, retention/pruning, S3-compatible remotes, edge backups, systemd timer. |
| WordPress ops | WP-CLI, PHP/config changes, cache clearing, cron runners, SMTP with explicit test sends. |
| Access and diagnostics | Per-site SFTP, logs, security audits, health checks, diagnostics, loopback-only browser panel. |
| Host firewall | ufw presets with an SSH-lockout guard, plus fail2ban bans that reach container traffic. |

## Quick start

### Requirements

- A fresh Ubuntu VPS with sudo. Ubuntu is the v1 target; other distributions are untested.
- Docker Engine + Compose plugin (the installer installs or verifies them).
- Python 3.10+.
- A domain whose DNS can point at the VPS before you enable TLS.
- Outbound access to GitHub, image registries, Let's Encrypt, and public-IP services.

### Install

Review the installer, pin the release tag, and let it verify the source archive against the checksum published for that release:

```bash
curl -fsSLO https://raw.githubusercontent.com/wpfyorg/wpfy/v1.0.0/install.sh
less install.sh

sudo WPFY_REF=v1.0.0 \
  WPFY_SOURCE_SHA256=<SHA-256 from the v1.0.0 release page> \
  bash install.sh
```

The checksum must come from the [v1.0.0 release](https://github.com/wpfyorg/wpfy/releases/tag/v1.0.0); one from an earlier release will correctly abort the install. Logs go to `/var/log/wpfy/install.log`. `--dry-run`, `--verbose`, and `--no-color` are available.

### First site

```bash
wpfy stack install --nginx --php --mysql   # pull images, start the shared Traefik edge
wpfy run example.com --wp                  # create and provision WordPress
wpfy site ssl example.com --letsencrypt    # request TLS (DNS/IP preflight runs first)
wpfy site status example.com
wpfy debug
```

If DNS is already correct, `wpfy run example.com --wp -le` does creation and TLS in one step.

### Updates

The installer places the updater's trust anchor at `/etc/wpfy/update_trust.gpg` (root-owned). Manifests and wheels are accepted only from the signed GitHub release lane — never PyPI or a branch.

```bash
wpfy update            # inspect local state, no network
wpfy update --check
wpfy update --apply --yes
wpfy update --rollback
```

RC checks need an explicit channel endpoint via `WPFY_UPDATE_RC_MANIFEST_URL`. `--force` is a deprecated alias for `--apply --yes`.

### From source

```bash
git clone https://github.com/wpfyorg/wpfy.git
cd wpfy
PYTHONPATH=src python3 -m wpfy --help
pytest -q
```

## The panel

`wpfy panel` binds loopback only. Reach it from your workstation over a tunnel:

```bash
ssh -L 8642:127.0.0.1:8642 user@your-server
```

Pass the access token with `--token-file` or `WPFY_PANEL_TOKEN`; `--token` works but leaks the value into the process table and warns.

- **Accounts** — a first-run wizard creates the first administrator, then both setup routes close permanently. Administrators and site-managers are named users; a site-manager is scoped to its assigned sites and refused everything else, including the event stream for sites it does not manage. TOTP enrolment is verified against a real code before it persists.
- **Sites** — a three-step wizard with a dry-run plan before anything is written and a background job reporting live steps. Site detail spans Overview, Settings, Data, Access, and Automation: health and diagnostics, PHP/cache/vhost/security behind one preview-and-apply bar, databases and backups, SFTP and files and WP-CLI, and cron. New or rotated credentials are shown once. Deletion requires the exact domain typed and is refused if the pre-delete backup fails.
- **Server** — events, users, services, remote backup destinations and schedule, ufw and fail2ban, SMTP, basic-auth inventory, settings, instance facts. Long operations run as jobs tracked in a header popover, with a detail page each; `wpfy log events` shows the same events from the CLI. The SMTP page stores transport settings and sends test messages only — **alerting is not implemented**, nothing in wpfy emails you when something fails.
- **CSP** — `default-src 'self'`. No third-party script, style, font, or image.

**Publishing it.** `wpfy panel expose` asks for the domain and, if the host has no ACME contact yet, the Let's Encrypt address that decides whether a certificate can issue at all. It refuses without named-user authentication, at least one enrolled TOTP factor, a passing DNS/IP preflight, and the domain typed back exactly. Basic auth can sit in front of the published router.

For a host with no domain, `wpfy panel expose --no-domain` publishes on the machine's public address over a self-signed certificate, printing its SHA-256 fingerprint to check against the browser warning plus a single-use setup link; start it with `wpfy panel --public`. That mode is a stopgap — the certificate chains to nothing. Rate limiting still applies: the panel enforces a per-client-IP limit in its own handler in every exposure mode.

## How it works

```mermaid
flowchart LR
    Internet[Internet] --> Edge["Shared Traefik edge\nRouting and ACME TLS"]
    Edge --> WebA["site-a web: Nginx"]
    Edge --> WebB["site-b web: Nginx"]

    subgraph SiteA["Site A: one Compose project · private network · unique UID"]
        WebA --> AppA["PHP-FPM"]
        AppA --> DBA["MariaDB"]
        AppA --> RedisA["Redis (optional)"]
        SFTPA["SFTP (optional)"]
    end

    subgraph SiteB["Site B: separate Compose project · private network · unique UID"]
        WebB --> AppB["PHP-FPM"]
        AppB --> DBB["MariaDB"]
        AppB --> RedisB["Redis (optional)"]
        SFTPB["SFTP (optional)"]
    end
```

Only the web container joins Traefik's shared routing network; the database and optional Redis stay on the site's private network. The persisted site definition renders that site's Compose file and environment, so lifecycle changes are reproducible and scoped to one project.

```
src/wpfy/                    # the CLI — flat package, no subpackages
├── cli.py                   # argparse tree → handler dispatch
├── site_lifecycle.py        # orders mutations: create → update → enable SSL
├── site_definition.py       # SiteDefinition — authoritative persisted site state
├── site_layout.py           # renders compose.yaml, .env, bootstrap/backup/health scripts
├── site_runtime.py          # docker compose execution, health checks, wp-cli runner
├── certificate_lifecycle.py # DNS/IP preflight → ACME issuance → renewal
├── panel_static/            # panel frontend (HTML/CSS/JS, vendored Tabler)
└── ...                      # registry, traefik, sftp, backups, panel server, and more
docker/php-fpm/              # per-site PHP-FPM image build context
install.sh                   # installer entry point (staged app dirs under /opt/wpfy)
```

`src/wpfy` is deliberately flat. [AGENTS.md](AGENTS.md) has the full module map and how a request flows from `cli.py` to the domain modules.

## Commands

Flat commands are the primary surface; grouped `site` and `stack` commands cover what has no flat equivalent yet.

| Need | Command |
|---|---|
| Create a site | `wpfy run <domain> --wp` |
| Check a site | `wpfy site status <domain>` |
| Manage TLS | `wpfy site ssl <domain> --letsencrypt` · `--preflight-only` · `--status` · `--renew` |
| Back up or restore | `wpfy backup <domain>` · `wpfy restore <domain> --latest` |
| Run WordPress CLI | `wpfy wp <domain> <wp-cli args>` |
| Control runtime | `wpfy up\|down\|pull <domain>` |
| Inspect or edit config | `wpfy config <domain> --php 8.3` · `wpfy edit <domain>` |
| Per-site SFTP | `wpfy sftp <domain> --enable\|--status\|--disable` |
| Diagnose or audit | `wpfy debug [domain]` · `wpfy log show <domain> --nginx -f` · `wpfy secure <domain>` |
| Start panel | `wpfy panel` |

Run `wpfy <command> --help` for arguments and examples.

<details>
<summary>More operator surfaces</summary>

| Group | Commands |
|---|---|
| Site and runtime | `wpfy site list\|info\|show\|update\|delete`, `wpfy compose`, `wpfy exec`, `wpfy cp`, `wpfy refresh`, `wpfy healthcheck`, `wpfy motd` |
| Backups | `wpfy backup prune\|storage\|remote\|edge\|schedule`, `wpfy restore edge` |
| Operations | `wpfy clean`, `wpfy log`, `wpfy cron`, `wpfy smtp`, `wpfy dns cloudflare`, `wpfy utility`, `wpfy update`, `wpfy version` |
| Shared stack | `wpfy stack install\|status\|upgrade\|remove\|purge` |

`wpfy --help` shows the complete tree. Commands that delete sites, remove volumes, purge the shared stack, or remove remote backups require explicit confirmation or `--force`.

</details>

### Backups

An archive holds the site configuration, application files, generated web/PHP configuration, and a database dump when the database is running. Creation verifies the archive before publishing it; restore validates members and disk space before touching the live runtime, preserves the live database credentials, then restarts and imports.

Local listing, `--latest` restore, retention/pruning, verified copies to a directory, S3-compatible upload with named storage profiles, remote list/restore/delete/prune, one systemd timer, and Traefik/ACME edge backup and restore are all supported. Remote deletion and pruning are always explicit — wpfy manages its own object keys and does not touch your bucket's lifecycle policy.

## Safety model

The model reduces accidental cross-site coupling. It is not a security guarantee.

- **Per-site Compose projects** — distinct containers, data, files, and database state.
- **Network boundaries** — database and Redis private to the site; only the web container joins the shared routing network.
- **Unix identity** — a unique UID per site, applied to that site's files.
- **Nginx hardening** — `nginxinc/nginx-unprivileged`, with generated config denying common sensitive paths.
- **Secrets** — site `.env` files restricted, local backup archives written `0600`.
- **Panel exposure** — ad-hoc `wpfy panel` stays on loopback and SSH tunnelling is the recommended path. The opt-in exposed service binds only the dedicated `wpfy-panel-edge` gateway address; wildcard, public, and off-network binds are refused, so traffic arrives through Traefik. `--no-domain` is the one exception and has no CA-issued chain.

Where it ends:

- Docker-daemon access and Traefik's Docker socket access are host-level trust boundaries. A Docker or host compromise defeats per-site isolation.
- No independent security audit or penetration test.
- Hosting mutually untrusted tenants on a shared host is out of scope.

Read [SECURITY.md](SECURITY.md) before production use or security testing.

## Limitations

**Validated live** on clean Ubuntu 24.04 hosts: the panel auth/authz/HTTP-hardening surface, the Traefik Docker-socket-proxy allowlist (ADR 0034, including POST-mutation refusal), the install path and its checksum gate, ufw against operator-authored rules, `DOCKER-USER` ban placement, diagnostics redaction, the IPv6 firewall paths and client-identity chain, an organically triggered IPv6 ban that refused a real external client, systemd cron and backup timers including failure paths, destructive shared-stack mutations, and a full 65535-port external scan showing only 22, 80, and 443 open.

**Unproven**, tracked for a later release:

- **Real-provider S3** — interoperability needs credentials for an actual provider; local tests do not substitute.
- **scrypt saturation** — needs distributed load the validation hosts cannot generate.
- **IPv4 external-origin bans** — the 2026-09-01 run proved an IPv6 ban holds without leaking into IPv4, but never banned an IPv4 source.
- **`wpfy stack install` exit-3 refusal** of an existing IPv4-only edge network, never triggered on Docker 29.7.2.
- **Domainless panel bind on a dual-stack host** — `validate_panel_edge_bind`'s IPv6 branch is no longer dead code but was not exercised live.

**Out of scope in v1:** `wpfy stack migrate` does not migrate host-installed WordPress stacks. The MySQLTuner helper is skipped until a vetted pinned image exists. phpMyAdmin, Adminer, and Composer helpers are pull-only. wpfy does not manage host-level SSH, Netdata, or similar services. No host compatibility matrix is published, though the PHP image workflow builds `linux/amd64` and `linux/arm64`. Wildcard TLS works only through the Cloudflare DNS flow.

Interfaces follow semantic versioning from v1.0.0 onward; breaking changes wait for a major release. [ROADMAP.md](ROADMAP.md) lists planned work — planned is not shipped.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md), keep changes focused, and run `pytest -q` before opening a pull request. [Bug reports](https://github.com/wpfyorg/wpfy/issues/new?template=bug_report.md) and [feature requests](https://github.com/wpfyorg/wpfy/issues/new?template=feature_request.md) are welcome — redact domains, IPs, tokens, passwords, and `.env` contents.

Report vulnerabilities through [GitHub Security Advisories](https://github.com/wpfyorg/wpfy/security/advisories/new), never a public issue.

Licensed under the [GNU Affero General Public License v3.0 only](LICENSE).
