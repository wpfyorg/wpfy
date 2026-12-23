# WPFY panel on Cloudflare

[![Install with Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/wpfyorg/wpfy/tree/main/cloudflare)

Deploy the dashboard, API, and D1 job database to **your** account. WordPress, Docker, and site data stay on your VPS. The panel receives inventory and job results. Only grant operations you trust the panel to perform.

## Deploy

1. Open the button above and authorize Cloudflare to create a repository. Choose a new Worker and a **new D1 database**. Keep the `DB` binding and the default deploy command. Do not reuse an existing controller's name or database.
2. Set `PANEL_PASSWORD` in the setup form. Generate a unique random secret with `openssl rand -hex 32` and save the output in your password manager. Use 24–256 printable ASCII characters without spaces. Never commit the value.
3. Deploy. The `deploy` script applies the D1 migrations before publishing the Worker. Open the HTTPS `workers.dev` address and use the browser sign-in prompt: username **admin**, password **your secret**.

If the prompt was skipped, set `PANEL_PASSWORD` as a **Secret** under Workers & Pages → your Worker → Settings → Variables and Secrets, then deploy the change. The panel denies access until configured. Rotate the secret there if it leaks. Browsers can remember Basic credentials until closed. Use Access for shared machines, MFA, and additional users.

## Connect a VPS

Install [the WPFY runtime from main](https://github.com/wpfyorg/wpfy#quick-start) on Ubuntu 24.04. The v1.0.0 release predates the agent. No web panel needs to run on the VPS.

Choose **Add server**. Run the displayed command on the VPS and enter its single-use token at the private prompt. Do not put it in a URL or command line. Then run:

```bash
sudo /opt/wpfy/venv/bin/python -m wpfy.agent run --once
sudo /opt/wpfy/venv/bin/python -m wpfy.agent run
```

The second command keeps polling. Use a service manager for unattended operation. Check the inventory and queue a health check. Only health checks are allowed by default. To opt into runtime controls, stop the agent, set the complete local policy, then restart it:

```bash
sudo /opt/wpfy/venv/bin/python -m wpfy.agent policy \
  --allow-operation site.health --allow-operation site.start \
  --allow-operation site.stop --allow-operation site.restart
```

The agent polls over outbound HTTPS. Do not open an inbound management port. To retire a deprecated VPS panel service, verify your migration first. Local panel accounts and permissions do not transfer automatically.

## Cloudflare Access setup

For named users, configure a custom domain and an Access self-hosted application with an email allowlist and MFA. Bypass Access **only** on `/agent/*`, where the Worker authenticates agents separately. Disable `workers_dev` and preview URLs. Configure all three Worker variables together:

- `ACCESS_TEAM_DOMAIN`: `<team>.cloudflareaccess.com` without a scheme
- `ACCESS_AUD`: application audience tag
- `ADMIN_EMAILS`: comma-separated owner email addresses

Remove `PANEL_PASSWORD` when switching to Access. Setting any nonempty Access variable disables password authentication, including when the Access configuration is incomplete. Verify that anonymous requests to the dashboard and API are denied.

## Local checks and manual deployment

Use Node 22.17+ and run `npm ci`, `npm test`, and `npm run check` in this directory. For a manual deployment, run `npx wrangler d1 create wpfy-control-plane` and replace the placeholder database ID in your deployment copy of `wrangler.jsonc`. Set the secret with `npx wrangler secret put PANEL_PASSWORD` and run `npm run deploy`. Keep local test credentials in `.dev.vars` only. The Deploy to Cloudflare flow handles database provisioning and ID substitution for you.
