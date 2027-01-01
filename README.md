# m365tool

MSP-first Microsoft 365 security monitoring: collect each tenant's audit log, sign-ins and security posture
(read-only), find what is wrong, and show it in a drill-down console. Development stage; one tenant connected.

## What is here

| Path | What it is |
| --- | --- |
| `m365lib.py` | Shared code: config, certificate sign-in (app-only), HTTP with retry, SQLite schema |
| `collector.py` | Every 15 minutes: Management Activity API audit feeds, Entra sign-ins, and an hourly posture snapshot (users, groups, MFA registration, admin roles, Conditional Access, licenses, Secure Score, security defaults). GET calls only. |
| `dashboard.py` | Read-only drill-down web console on 127.0.0.1:8443: all tenants → tenant → category → item → raw record |
| `findings.py` | Posture model and rule checks, shared by the dashboard and the alert engine |
| `alerts.py` | Alert engine: new, escalated, new-activity and resolved findings; Teams (Workflows webhook) and SMTP delivery; collector-failure hook |
| `emailcheck.py` | Email check: a suspicious email (.eml, .msg or pasted headers + text) checked for malware, phishing and spam; report, block-list commands, reporting steps, customer reply and Outlook drafts |
| `auth.py`, `users.py` | Microsoft sign-in, sessions, first-run setup, the user list and audit log |
| `onboard.py` | Connect a customer tenant, read-only |
| `tests/` | `test_access.py`: sign-in, users, onboarding. `test_masking.py`: planted secrets must never reach the AI |
| `version.py` | Version and build number (`python3 version.py stamp` on every deploy) |
| `icons.py`, `static/` | Icon pack: app icon, line icons for menus and tabs, PNG and .ico files, The Steele Group logo |
| `tools/make_icons.py` | Redraws the PNG and .ico files from `icons.py` (run on a Windows PC; uses Edge) |
| `units/` | systemd units: collector service + 15-minute timer, dashboard service, collector-failure alert (hardened, run as `deploy`) |
| `tools/testpull.py` | Read-only smoke test of the app registration and permissions |
| `tools/startfeeds.py` | One-time: start the four audit feed subscriptions for a tenant |
| `infra/setup-data-disk.sh` | Dev VM: LUKS2 data disk unlocked by the vTPM; moves Docker, containerd and `/srv/m365tool` onto it; turns swap off |

Standard library Python only (3.12); `openssl` is used to sign the client assertion. No packages to install.

## Rules

- **Never changes a tenant's users, settings, policies or data.** Collection only reads. What is written, and where:
  - alert emails, sent from the one mailbox connected in Settings (a copy lands in its Sent Items);
  - Outlook drafts in that same mailbox, only when someone clicks the draft button in Email check; never sent. Both use the separate "m365tool mail" app (`mailsend.py`, delegated `Mail.Send` and `Mail.ReadWrite`), not the app that reads tenants;
  - our own audit feed subscription, started once per tenant (`tools/startfeeds.py`, `onboard.start_feeds`).

  **One exception, `exosetup.py`:** the wizard's "Set up Exchange reading" button runs `tools/exo_grant_readonly.ps1`, which registers the reader app in Exchange and creates and assigns its read-only roles. It runs only with the one-time sign-in of an admin of that tenant, through the separate "m365tool setup" app (delegated `Exchange.Manage`); no refresh token is requested and the access token is never written anywhere. The script can also be run by hand.
- **Read-only against Sophos Central.** `sophos.py` sends the sign-in, GET requests, and Sophos Email's quarantine search, which Sophos offers only as a POST and which changes nothing. `search()` allows exactly the two search paths and no other POST; release, delete, clawback and download are never sent. The credential's role is Service Principal ReadOnly.
- **Encryption rule.** Everything we hold about a tenant sits on encrypted storage. On the dev VM that is the LUKS disk mounted at `/data` (`/srv/m365tool` is bound to it).
- **No secrets in git.** Certificates, keys, tenant IDs, the database and raw audit data live outside this folder (`/srv/m365tool/secrets`, `config`, `state`, `raw`). `.gitignore` blocks them as a second safeguard.
- **Suspicious email is never opened.** Email check parses and scans uploads in a child process with memory/CPU limits, shows links as text only, never renders the HTML, never visits a link, and only looks up hashes, URLs and domains (it never uploads a file or submits a scan). Drafts are only ever drafts: nothing is sent.
- **Times.** Stored in UTC, shown in the time zone of the computer displaying the page: `static/nav.js` puts the browser's zone in the `m365tool_tz` cookie and `set_zone()` applies it per request (pages, day filters, daily counts, CSV). Alerts, email and the command line have no viewer, so they use the server's zone and name it (CST). New code: `show()`, `local_day()`, `day_range()` and `localize()` in m365lib.py; never slice a stored time, and never sort by a shown one (it is 12-hour AM/PM). Text saved for later (alert details, AI analyses) is written inside `for_storage()`: 24-hour, with "UTC" in it, and is converted when shown. Raw email headers and the exact AI input stay as they were.
- **Console navigation.** Every value links to more detail where possible, filters stack, and every page has a back arrow; Esc returns to the exact previous page.

## Alerts

After each collector pass, `alerts.py` compares every finding with its last state. A new finding, a raised
severity, new members in a finding (a new user, event or country) and a resolved finding each become an alert.
Alerts at or above `ALERT_MIN_SEVERITY` (default High) go to the channels in `config/alerts.env` (copy
`alerts.env.example`); every change shows on the dashboard's Alerts page. If the collector fails, systemd runs
`alerts.py failure`. Limitation: if the timer stops entirely, nothing alerts; the dashboard's collector finding shows it.

```bash
python3 alerts.py preview   # what would be sent; sends nothing
python3 alerts.py test      # one test message to each configured channel
```

## Email check (`emailcheck.py`)

Dashboard > Email check. Drop the email a customer forwarded (drag the attached email out of Outlook, or a saved
.eml/.msg; up to 35 MB), or paste the Internet headers and text. When the customer forwarded it as an attachment, the
attached email is checked and the customer becomes the reply-to (choose "Check the outer email instead" to override).

Pipeline (background job, usually 30-60 s; the AI verdict is most of it. A free VirusTotal key gets 4 ranked lookups a check, shared 4-a-minute across checks):

1. Parse + static scan in a child process (`emailcheck.py _static <dir>`, 2.5 GB / 180 s CPU limits): headers, text,
   HTML (links with their shown text, forms, scripts), attachments: real file type (`file`), double extensions,
   VBA/XLM macros and encrypted Office files (oletools, msoffcrypto), remote templates and embedded objects in OOXML,
   RTF objects, PDF actions and links, zip contents (locked archives, risky names, zip bombs), HTML smuggling.
   `.msg` files are read with extract-msg. Attachments are deleted after scanning.
2. ClamAV (`clamav-daemon`, socket `/var/run/clamav/clamd.ctl`, INSTREAM) on every attachment and the whole file.
3. Lookups: DNS (SPF, DMARC, MX) with `dig`; domain registration date from rdap.org; VirusTotal v3 lookups of file
   hashes, URLs and domains (`VT_API_KEY`, 4 a minute on a free key, at most 12 per check); Google Safe Browsing
   (`GSB_API_KEY`); urlscan.io search of existing public scans (`URLSCAN_API_KEY` optional). Safe Links, Sophos
   time-of-click, Proofpoint and simple redirect wrappers are unwrapped first.
4. AI verdict (Claude, same `config/ai.env` as the analyst). The recipient side is pseudonymized before sending:
   addresses and names in To/Cc/Delivered-To, the reporter, the technician's mailbox, every user and alias of a matching
   tenant, the tenant's domains and name, private IPs. Sender, links, message text and public IPs stay real. The step is
   skipped (`ai_refusal`) when the email involves a connected customer whose AI analysis is off, or shows no address to tell
   whose it is while there is such a customer; the rule-based verdict is used. Customers not connected here are not covered. The exact text sent is
   stored and linked from the report.
5. Report page: verdict, evidence, a customer reply (editable) with "Create Outlook draft" (Graph, delegated
   Mail.ReadWrite on the m365tool mail app; becomes a reply in the customer's thread when their forward is in the
   connected mailbox), `.eml` download fallback, Tenant Allow/Block List commands (`New-TenantAllowBlockListItems`),
   Sophos steps, and reporting: an APWG draft with the email attached (reportphishing@apwg.org, the address the FTC
   recommends), ReportFraud.ftc.gov, cisa.gov/report and Defender Submissions, with a summary to paste (query strings
   removed so the victim's address is not passed on).

Free mail providers and big platforms are never proposed as whole-domain blocks. Settings > Email check holds the keys,
the reply signature and how long uploads are kept (`EMAILCHECK_KEEP_DAYS`, default 30; results are kept). Stored under
`state/emailcheck/<id>/` (mode 700/600) and table `email_checks`.

Reply signature: plain text (`EMAILCHECK_SIGNATURE`) and/or HTML (`config/email-signature.html`, stored as pasted and
cleaned each time it is used: an allow-list of formatting tags and attributes, no scripts, event handlers, forms, data:
or http: images, or CSS url()/expression). A logo (`config/signature-logo`, PNG/JPG/GIF up to 1 MB) is embedded as an
inline attachment (`cid:siglogo`) in drafts and the .eml download, so it shows even when pictures are blocked; the
local image in an Outlook `.htm` signature (`Name_files/image001.png`) becomes that logo in place, otherwise the logo
goes under the signature at `EMAILCHECK_LOGO_WIDTH` pixels.

CLI: `../venv/bin/python emailcheck.py check <file> [reply-to]`, `emailcheck.py prune`.
Needs (installed Dec 22): `clamav clamav-daemon` (apt), `extract-msg oletools` (venv).

## Dashboard sign-in (`auth.py`, `users.py`)

Every page needs a signed-in person; only `/login`, `/auth/*` and the icons are open. Sign-in is Microsoft
(OpenID Connect code flow + PKCE) through the "m365tool console" app registration: single tenant, redirect
`http://localhost:8443/auth/callback`, "Assignment required" off (the user list below is the gate), admin consent
granted once, no permissions beyond the default User.Read. Its
token request is signed with `secrets/console-app.{key,crt}` (made on the VM; Entra holds only the public part).
MFA is enforced by the tenant's Conditional Access, not by the dashboard (v2 ID tokens carry no `amr`).

People are matched by tenant ID + object ID (`state/console.db`, mode 600). Roles: admin, tech, customer viewer
(viewers come with customer onboarding). Settings pages are admin only. Sessions are server-side: the cookie
(`m365s`, HttpOnly, Secure, SameSite=Lax) holds a random ID and only its SHA-256 is stored; 30 minutes idle,
12 hours total; each session has its own form token. The `audit` table is append-only (triggers refuse UPDATE and
DELETE) and records sign-ins, refusals, sign-outs, emergency links and user changes.

**Users page** (Settings > Users, admins): search our own directory, add as Admin or Tech, change role, end sessions,
remove. Every change is audited. Nobody can change their own access, and the last admin cannot be removed or demoted.
Nothing is written to Entra.

**First-run setup:** while there is no admin, `/login` leads to `/setup`, which needs a one-time code that only the
server shows (`users.py setup-code`, or the service log when the dashboard starts). It lasts 60 minutes and ten wrong
tries void it. Whoever then signs in with Microsoft becomes the first admin and the page closes for good.

**Tests:** `../venv/bin/python tests/test_access.py` (throwaway folder, fake Microsoft) covers sign-in, setup, users,
onboarding, and that a tech or a stranger is refused on every Settings route.

From the VM shell, as deploy: `../venv/bin/python users.py help`. `setup CLIENT_ID`, `add EMAIL [admin|tech]`
(object ID looked up with the read-only collector app), `list`, `remove`, `sessions`, `end-sessions [EMAIL]`,
`emergency-link EMAIL` (one-time, 15 minutes, admins only: the way in if Microsoft sign-in is down), `audit [N]`.

## Connecting customers (`onboard.py`, Settings > Tenants)

One multi-tenant app, "m365tool reader", lives in our tenant with `secrets/reader-app.{key,crt}`; `onboard.py make-cert`
makes the pair. A customer's Global Administrator approves it from a link, then an admin clicks Check and Start.

- **Read-only is checked, not assumed.** `check()` reads the permissions out of the tokens Microsoft issues and refuses
  the tenant if there is any permission outside `APIS`/`OPTIONAL`, or an admin role on the app. An already connected
  tenant that fails this check stops being collected. It cannot see roles given inside Exchange itself; there the
  grant script is what keeps the app to read-only roles (it fails if the app holds any other Exchange role).
- **Exchange setup (`exosetup.py`)** is the only thing here that changes a tenant; see Rules. Test the sign-in on your own
  tenant from Settings > Tenants first: that run only reads. `tests/test_exosetup.py` runs the real script against a
  stand-in Exchange module.
- **Nothing starts by itself.** No collection until Start, which needs a tick that the customer agreed. Exchange reading
  and AI analysis are off until turned on per tenant; `analyst.analyze()` refuses a tenant without that choice.
- **No Entra ID P1:** no sign-in log, last sign-in dates or MFA report. These show as unknown, never as missing MFA.
- **First pass:** a new customer's existing findings are listed, but only Critical ones send an alert.
- State is `config/tenants.json` (600). Disconnect stops collection and keeps the data. One key reaches every connected
  customer, so `secrets/` must stay on the encrypted disk; move it to a key vault or HSM before hosting.

## Version and build number

Format `Major.Minor.Patch.Build`, the same scheme as our other tools. `Major.Minor.Patch` is set by hand in
`version.py` when releasing. The build number is automatic: YYDDD (two-digit year + day of the year), so
`0.1.0.26355` was built on December 21, 2026. Every deploy runs `python3 version.py stamp`, which writes that
day's number into `BUILD` (not in git, like any build output); without a `BUILD` file the date of the newest
program file is used. The dashboard shows it in the header, the About box (header → About) and Collector health.
Release name: `m365tool-v0.1.0-Build26355`.

## Layout on the dev VM

```
/srv/m365tool/            (on the encrypted disk)
  app/                    this repository
  config/tenant.env       TENANT_ID, CLIENT_ID, CERT_KEY, CERT_CRT
  config/alerts.env       alert channels and threshold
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

## App registration (our own tenant)

Customers use the shared reader app above. Our own tenant has a single-tenant app, certificate credential, application permissions (all read-only): Microsoft Graph
`Directory.Read.All`, `AuditLog.Read.All`, `Policy.Read.All`, `Reports.Read.All`, `SecurityEvents.Read.All`;
Office 365 Management APIs `ActivityFeed.Read`. Admin consent granted by the tenant's admin.

## Settings and alert email (`settings.py`, `mailsend.py`)

The dashboard's Settings page (`/settings`) is the only place that changes anything, and it changes only m365tool's own
files (`config/alerts.env`, `config/email-oauth.json`, both mode 600 on the encrypted disk), never a tenant. Forms need a
per-start token, must come from the dashboard's own origin, and every request must use the tunnel's host name
(`localhost:8443`), which blocks other web sites and DNS-rebinding tricks. Saved passwords are never shown again.

Email methods, chosen on the page:
- **SMTP relay**: any SMTP server or relay the VM can reach (for example SMTPRelay365), STARTTLS, TLS or none, optional sign-in.
- **Microsoft 365 (OAuth)**: one multi-tenant public-client app registration made once by the MSP (delegated `Mail.Send`,
  `offline_access`, redirect `http://localhost:8443/settings/oauth/callback`, no secret). Each tenant then only clicks
  "Sign in with Microsoft" and accepts Microsoft's consent page with the mailbox that should send. Mail goes out through
  Graph `sendMail` from that mailbox only. Disconnect deletes the stored token.

High and Critical alerts, and test emails, are marked High importance (Graph `importance: high`, or the Importance and
X-Priority headers over SMTP).

## Search and change history (`search.py`, `history.py`)

**Search** on the main menu covers every customer; the **Search history** tab covers one. Same page, seventeen kinds: mailbox
access, groups, admin roles, accounts, licenses, forwarding and rules, sharing, files, apps, devices, settings, people
(including people who left), sign-ins, email, Sophos quarantine and the full audit log. Any column sorts, and CSV follows the sort.

- `history.index()` runs after every collector pass. It reads each new audit record once and writes what it means to
  `changes` (who, what, which mailbox/group/role/file, by whom), about 3% of the size of the records themselves. Names are
  resolved then, because Exchange names a mailbox by GUID and a person by display name. To add an operation, add a line
  to `OPS` and raise `VERSION`; the next pass rebuilds the table.
- `names` keeps every sign-in name and display name an object ever had here, so renamed and deleted people are still found.
- Opening a mailbox item (`MailItemsAccessed`, half of all records) is not in `changes`; use the full audit log or the mailbox reports.
- Records begin about a week before a customer was connected. The page says so next to every result: nothing on record is not "never".
- Searches never leave this server. CSV cells that start with `= + - @` get a leading apostrophe, because subjects and file names come from outside.
- **Lists.** `table()` lists sort in the browser when all rows are on the page (`sortable()` in nav.js). A list shown in
  pages passes `sort=` so the server sorts all of it; column expressions are fixed in code, never taken from the address.

```bash
python3 history.py index     # read new records now
python3 history.py rebuild   # start over from the stored records
```

## Questions in plain English (`ask.py`)

The box at the top of Search. Claude turns the question into one search or one report; this server runs it.

- **What leaves:** the question, with every word outside a fixed vocabulary (ordinary English, Microsoft 365 terms, countries, short
  numbers and dates) replaced by `name-1`, `name-2`, plus what each is ("person or mailbox", "customer", "not recognized here"), and today's
  date. A name does not have to be known to be hidden. `unsafe()` checks the finished text separately and stops the call. No record,
  result or count is ever sent, and the AI never sees what the search finds.
- **What comes back** is a search name and its boxes. `to_search()` checks or drops each part; the boxes pass the same filters as typed ones.
- **Off for a customer** whose AI is off: on its page, and for any question that names it or someone known only there.
- "Show what would be sent" sends nothing. "What was sent" is kept with each question (`asks` in console.db), for the asker and admins.
- `AI_ASK_DAILY_MAX` in `config/ai.env` (default 100) is separate from the limit for finding analyses. About 2.5 cents a question with Opus.
- Adding a word to the vocabulary lets it leave: never add one that is also a name. Keep negations in it, or a question can turn round.

## Find email and message history (`mailtrace.py`, `exo_worker.ps1`)

Dashboard tab **Find email** (`/t/<tenant>/mail-search`): any mix of From, To, Subject contains, Message text contains
and a date range. It searches every message that passed through Microsoft 365 in the last 90 days (Microsoft's message
trace limit), whatever folder it ended in. The hourly Exchange job copies message trace into `mail_trace`
(`mailtrace.collect`; the first run backfills 90 days, about a minute for 117k rows), and each search also asks Exchange
live. Picking a message opens `/t/<tenant>/message?mid=<Internet message ID>`: a plain-language, timed, step-by-step
history built from message trace details (receipt, spam and malware checks, mail flow rules, outside filtering services,
delivery folder, failures), quarantine, Defender verdicts (`TIMailData`, with SPF/DKIM/DMARC and a Threat Explorer
link) and the stored audit log (sent, opened with which program and IP, moved, deleted, purged), each linked to its record.

Exchange lookups go through one long-running `pwsh` helper per tenant (signs in once, Get- cmdlets only, stops after 20
idle minutes). The dashboard unit therefore has read-only access to /home and write access to the PowerShell cache.
Message trace and quarantine need only the View-Only Recipients role the setup script already assigns.

Optional Graph application permissions on the read-only app (Settings shows which are on):
- `Mail.ReadBasic.All`: where each copy is now (folder path incl. Recoverable Items, read state, Outlook on the web link).
  Never the message text.
- `Mail.Read`: also searches message text. Sensitive: it can read every mailbox.
Outlook client-only actions and Outlook cached-mode syncs are not itemised by Microsoft's audit, and the audit copy
starts the day collection began (Purview keeps 180 days).

## Reports

The reports page has one tab per category and a finder across all tabs. Mail flow (12 reports from `mail_trace`),
Email threats (6, from Defender records), Admin actions and audit (6), and sign-in and mailbox security analytics
(impossible travel, password spray, failures then success, new IP per account, mailbox access by program and IP, bulk
deletions) were added on Dec 21.

## Sophos Central (`sophos.py`)

Optional, per MSP: one Sophos Central API credential (role Service Principal ReadOnly) saved on the Settings page. A
partner credential reaches every Sophos customer. Each Microsoft 365 tenant is linked to one Sophos customer, matched
by name automatically or chosen on Settings (`state/sophos_map.json`). The hourly Exchange run (`exo.py`) then copies,
per linked tenant:

- Sophos Email quarantine and post-delivery quarantine (`sophos_quarantine`, 30 days back on the first run, then
  incrementally). Records carry the Internet message ID, so message history, Find email and the gateway work match
  them exactly to Microsoft's message trace.
- The email entries of Sophos's audit log (`sophos_audit`, 89 days back on the first run): who released or deleted a
  quarantined message, and allow/block list entries. Needed because Sophos drops a message from the quarantine list
  once it is released. Every six hours all 30 days are re-read, and records Sophos no longer lists get a `gone` time.
- Open Sophos Central alerts (`sophos_alerts`; an alert no longer listed was cleared in Sophos Central).

Message history and Find email then show each message's quarantine state (`outcomes()`): still held, released, deleted,
expired, or probably held (no Sophos record, but it came back 15 minutes or more after it was sent for scanning), with
the reason, who released it, and whether the sender is on the allow list. Two limits: Sophos has no API for the allow
list itself, so that part comes from the last 90 days of its log; and the log does not say whether an entry allows or
blocks, so an entry written within 10 seconds of a release counts as allow and with a deletion as block. The reason for
a message released before m365tool copied it is not available from Sophos.

Findings for the alert engine: open Sophos alerts (severity as Sophos rates it), mail pulled out of mailboxes after
delivery (7 days), and a failing copy. Seven reports sit under Email threats. `python sophos.py test` checks the
credential; `python sophos.py collect` copies now.

## Exchange rule inventory (`exo.py`, `exo_inventory.ps1`)

Hourly (`m365tool-exo.timer`), read-only, app-only with the tenant's existing m365tool certificate. Needs PowerShell 7
(`powershell` package from packages.microsoft.com) and Microsoft's `ExchangeOnlineManagement` module installed for
the `deploy` user. It reads every mailbox's forwarding, every inbox rule with `Get-InboxRule -IncludeHidden` (and marks
the hidden ones), mail flow rules, the outbound spam policy's auto-forwarding mode and remote domain auto-forward
settings. A read that takes over 10 minutes is stopped and tried once more. The result is the snapshot kind `exo`. `mailrules.inventory()` then flags suspicious rules that exist now (also
ones made before m365tool was collecting, and hidden rules) and resolves open threats that are gone. A mailbox that could
not be read is never taken as "rule removed".

Reports (Exchange Online category): All mail rules, Inbox rules, Hidden inbox rules, Legacy and client-only rules,
Mailbox forwarding, Mail flow rules, Suspicious mail rules, Auto-forwarding policy, and All mail rule changes (audit
log, including `UpdateInboxRules` from Outlook). Outlook client-only rules keep some details on the PC that made them;
Exchange lists them with less detail. All tenants are Exchange Online, so on-premises Exchange is not read.

One-time per tenant setup (a tenant admin does it by hand; m365tool never runs it):
1. Add the application permission Office 365 Exchange Online `Exchange.ManageAsApp` to the read-only app and grant consent.
2. Run `tools/exo_grant_readonly.ps1` as `deploy` (device-code sign-in; if the tenant blocks device codes, error 53003,
   copy it to a Windows PC with the ExchangeOnlineManagement module and add `-Browser`). It creates the Exchange service principal, a custom role
   "m365tool Inbox Rule Reader" cut down to `Get-InboxRule` only (Microsoft's view-only roles lack it), and assigns that
   role with View-Only Recipients and View-Only Configuration. The script header says how to undo it.

## Mail threats (`mailrules.py`)

Each collector pass reads new audit records for inbox rules (New-/Set-/Enable-/Remove-/Disable-InboxRule and
Outlook's UpdateInboxRules), mailbox forwarding (Set-Mailbox) and mail flow rules (New-/Set-/Remove-TransportRule),
and keeps one row per rule or forward in `mail_threats`. Flagged as High, or Critical when mail leaves the organization:

- rules that forward, redirect or forward as attachment
- rules that move mail to rarely checked folders (RSS Feeds, Conversation History, Archive, Deleted Items, Junk...) or delete it
- rule names that are not real names: blank, 1-2 characters, punctuation or digits only, one repeated character, random consonants
- rules that match money or security words (invoice, payment, wire, password...) and hide or forward the mail
- mailbox forwarding, and mail flow rules that redirect, BCC or add recipients

A threat stays open, with no 7-day limit, until the audit log shows it removed, turned off or cleared. Ordinary rules
stay in the Medium "inbox rule changes" finding. While any threat is open, every dashboard page shows a flashing
HIGH ALERT banner (static when the browser asks for reduced motion). "Hide for 15 min" hides it in that browser only.
It comes back after 15 minutes, or within a minute when a new threat appears. Pages: `/mail-threats`,
`/t/<tid>/mail-threats`, `/t/<tid>/mail-threat/<id>` (fix steps and PowerShell). The finding `mail_threats` alerts by
email with High importance headers and a "HIGH ALERT:" subject; every High or Critical alert email is marked High importance.

    ../venv/bin/python mailrules.py list [all]
    ../venv/bin/python mailrules.py expect <id> <note>    # same as the button
    ../venv/bin/python mailrules.py rescan

**Mark as expected** (admins only, with a note, logged) silences one rule for everyone while it stays as approved. The
approval keeps a fingerprint of the whole rule from the Exchange inventory. The alert opens again if the conditions,
actions or targets change, a second rule gets the same name, or an audit record shows an edit after the approved state.
A rule that is removed or turned off and later comes back needs a new approval. Tests: `tests/test_mailrules.py`.

Microsoft delivers these audit records 30 minutes to several hours after the change, so "immediately" means the first
collector pass after the record arrives.

## AI analyst (`analyst.py`)

Explains a finding and drafts the fix with Claude (`claude-opus-5-5` by default, structured JSON output,
server-side refusal fallback). It runs from the alert engine for new, escalated or new-activity alerts at or
above `AI_MIN_SEVERITY`, and once per unchanged finding (the evidence fingerprint must change to re-run).

**Privacy.** What leaves is masked customer data, not "no customer data". Replaced with placeholders (`user-3@domain-1`,
`ip-7`, `policy-1`, "the tenant"): every email address, user principal name, display name, verified domain, tenant name and
prefix, IP address, object ID and internal user number, and every name or text the customer chose (policies, rules, folders,
files, sites, groups, apps other than Microsoft's own). Audit record values are masked unless `safe()` knows them to be harmless,
so an unknown kind of value is hidden. Still readable: times, countries, counts, results, admin roles, licenses, MFA methods,
settings. `leaks()` checks the finished text and refuses to send it if an identity is left. The answer is mapped back on the VM. The exact text sent is stored with each
analysis and shown on the dashboard ("What was sent"); "See exactly what would be sent" previews it before any key exists.

**Setup.** Needs the official `anthropic` Python package and a Claude Console API key in `config/ai.env`
(see `ai.env.example`). With either missing it does nothing and says why. The package lives in a venv outside
the repo, and the service units run from it:

    sudo apt install python3.12-venv
    python3 -m venv /srv/m365tool/venv && /srv/m365tool/venv/bin/pip install anthropic

    ../venv/bin/python analyst.py preview <tenant-id> <finding-key>   # what would be sent; sends nothing
    ../venv/bin/python analyst.py run <tenant-id> <finding-key>       # analyze now
    ../venv/bin/python analyst.py open                                # analyze every open finding not yet analyzed

Dashboard: each finding has its own page (`/t/<tenant>/finding/<key>`) with the analysis, steps, effect on
users, and the token cost.

## Reports (`reports.py`)

172 reports in 16 categories (users, MFA, admins, licenses, groups, sign-ins, Conditional Access, Entra ID
changes, Exchange admin, mailbox activity, SharePoint/OneDrive, sharing, Teams, security and compliance, Secure
Score, tenant). Each is declared once in `reports.py` and rendered by the dashboard at `/t/<tenant>/reports`
(catalog with live row counts) and `/t/<tenant>/report/<id>`; add `?format=csv` for a CSV download. Sign-in and
audit reports take a time window (`w=1|7|30|90|all`); directory reports use the latest snapshot. Every cell
that has more detail links to it, following the same Esc / back-arrow rule as the rest of the console.

Adding a report is one line, for example:

    ev("mbx_perms", "exchange", "Mailbox permissions added", "Full Access granted.", ["Add-MailboxPermission"])

Reports with no data yet (Teams, DLP, sharing) fill in as the tenant produces those records.
