"""Operator settings kept in config/alerts.env (encrypted disk, mode 600). Shared by the alert engine and the
dashboard's Settings page. Secrets are written here but never sent back to a browser."""
import os, tempfile
from m365lib import ROOT

CONF_FILE = f"{ROOT}/config/alerts.env"

# key, label, default, secret
FIELDS = [
    ("EMAIL_METHOD", "Email method", "off", False),          # off | relay | oauth
    ("SMTP_TO", "Send alerts to", "", False),                 # comma list, used by both methods
    ("ALERT_MIN_SEVERITY", "Minimum severity", "High", False),
    ("SMTP_HOST", "Relay host", "", False),
    ("SMTP_PORT", "Relay port", "587", False),
    ("SMTP_SECURITY", "Relay security", "starttls", False),  # starttls | tls | none
    ("SMTP_USER", "Relay user name", "", False),
    ("SMTP_PASSWORD", "Relay password", "", True),
    ("SMTP_FROM", "From address", "", False),
    ("OAUTH_CLIENT_ID", "App (client) ID", "", False),
    ("OAUTH_AUTHORITY", "Sign-in authority", "organizations", False),
    ("TEAMS_WEBHOOK_URL", "Teams webhook URL", "", True),
    ("DASHBOARD_BASE", "Dashboard address in alerts", "http://localhost:8443", False),
    ("SOPHOS_CLIENT_ID", "Sophos client ID", "", False),
    ("SOPHOS_CLIENT_SECRET", "Sophos client secret", "", True),
    ("VT_API_KEY", "VirusTotal API key", "", True),
    ("GSB_API_KEY", "Google Safe Browsing API key", "", True),
    ("URLSCAN_API_KEY", "urlscan.io API key", "", True),
    ("EMAILCHECK_SIGNATURE", "Signature for customer emails", "", False),   # newlines stored as \n
    ("EMAILCHECK_KEEP_DAYS", "Keep uploaded emails for (days)", "30", False),
    ("EMAILCHECK_LOGO_WIDTH", "Signature logo width (pixels)", "200", False),   # HTML signature + logo live in config/email-signature.html, config/signature-logo
]
DEFAULTS = {k: d for k, _, d, _ in FIELDS}
SECRET = {k for k, _, _, s in FIELDS if s}


def load(path=None):
    c = dict(DEFAULTS)
    p = path or CONF_FILE
    if os.path.exists(p):
        for line in open(p, encoding="utf-8"):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                c[k.strip()] = v.strip().strip('"')
    # files written before the Settings page: SMTP_STARTTLS and no EMAIL_METHOD
    if "SMTP_SECURITY" not in _raw_keys(p) and c.get("SMTP_STARTTLS") == "0":
        c["SMTP_SECURITY"] = "tls" if c.get("SMTP_PORT") == "465" else "none"
    if "EMAIL_METHOD" not in _raw_keys(p) and c.get("SMTP_HOST"):
        c["EMAIL_METHOD"] = "relay"
    return c


def _raw_keys(p):
    if not os.path.exists(p):
        return set()
    return {l.split("=", 1)[0].strip() for l in open(p, encoding="utf-8") if "=" in l and not l.lstrip().startswith("#")}


def clean(v):
    """One line, no control characters: the file is KEY=value lines."""
    return "".join(ch for ch in str(v) if ch.isprintable()).strip()


def save(updates, path=None, clear=()):
    """Merge updates into the file and write it atomically (mode 600). A secret left blank keeps its old value
    unless it is named in `clear`."""
    p = path or CONF_FILE
    cur = load(p)
    for k, v in updates.items():
        if k in SECRET and v == "":
            continue
        cur[k] = clean(v)
    for k in clear:
        cur[k] = ""
    cur.pop("SMTP_STARTTLS", None)
    lines = ["# m365tool alert settings. Written by the dashboard Settings page; safe to edit by hand.",
             "# Never commit this file."]
    known = [k for k, _, _, _ in FIELDS]
    for k in known + sorted(set(cur) - set(known)):
        lines.append(f"{k}={cur.get(k, '')}")
    d = os.path.dirname(p)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".alerts.env.")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)
    return cur
