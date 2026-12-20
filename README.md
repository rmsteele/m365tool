# m365tool

MSP-first Microsoft 365 security monitoring: collect each tenant's audit log, sign-ins and security posture
(read-only), find what is wrong, and show it in a drill-down console. Development stage; one tenant connected.

## What is here

| Path | What it is |
| --- | --- |
| `m365lib.py` | Shared code: config, certificate sign-in (app-only), HTTP with retry, SQLite schema |
| `collector.py` | Every 15 minutes: Management Activity API audit feeds, Entra sign-ins, and an hourly posture snapshot (users, groups, MFA registration, admin roles, Conditional Access, licenses, Secure Score, security defaults). GET calls only. |
| `dashboard.py` | Read-only drill-down web console on 127.0.0.1:8443: all tenants → tenant → category → item → raw record |
| `units/` | systemd units: collector service + 15-minute timer, dashboard service (hardened, run as `deploy`) |
| `tools/testpull.py` | Read-only smoke test of the app registration and permissions |
| `tools/startfeeds.py` | One-time: start the four audit feed subscriptions for a tenant |
| `infra/setup-data-disk.sh` | Dev VM: LUKS2 data disk unlocked by the vTPM; moves Docker, containerd and `/srv/m365tool` onto it; turns swap off |

Standard library Python only (3.12); `openssl` is used to sign the client assertion. No packages to install.

## Rules

- **Read-only against tenants.** Collection uses GET calls only. The single exception is starting audit feed subscriptions (`tools/startfeeds.py`), which changes no tenant data.
- **Encryption rule.** Everything we hold about a tenant sits on encrypted storage. On the dev VM that is the LUKS disk mounted at `/data` (`/srv/m365tool` is bound to it).
- **No secrets in git.** Certificates, keys, tenant IDs, the database and raw audit data live outside this folder (`/srv/m365tool/secrets`, `config`, `state`, `raw`). `.gitignore` blocks them as a second safeguard.
- **Console navigation.** Every value links to more detail where possible, filters stack, and every page has a back arrow; Esc returns to the exact previous page.

## Layout on the dev VM

```
/srv/m365tool/            (on the encrypted disk)
  app/                    this repository
  config/tenant.env       TENANT_ID, CLIENT_ID, CERT_KEY, CERT_CRT
  secrets/                app certificate + key, GitHub deploy key
  state/collector.db      SQLite: events, signins, snapshots, cursors, runs (every row has tenant_id)
  raw/audit/<tenant>/<feed>/<day>/<contentId>.jsonl.gz
```

## Running

```bash
python3 collector.py run        # one collection pass (the timer does this every 15 minutes)
python3 collector.py status     # what has been collected
python3 collector.py reindex    # rebuild the events table from raw files
sudo systemctl status m365tool-collector.timer m365tool-dashboard.service
```

View the console from the host through an SSH tunnel:

```bash
ssh -N -L 8443:127.0.0.1:8443 m365tool-dev    # then open http://localhost:8443/
```

## App registration (per tenant)

Single-tenant app, certificate credential, application permissions (all read-only): Microsoft Graph
`Directory.Read.All`, `AuditLog.Read.All`, `Policy.Read.All`, `Reports.Read.All`, `SecurityEvents.Read.All`;
Office 365 Management APIs `ActivityFeed.Read`. Admin consent granted by the tenant's admin.
