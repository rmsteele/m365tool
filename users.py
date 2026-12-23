#!/usr/bin/env python3
"""Dashboard users, from the VM shell. The only way to add the first admin, and the break-glass path.

  users.py setup CLIENT_ID          save the "m365tool console" app's client ID (the certificate is already on the VM)
  users.py add EMAIL [admin|tech]   add a person (default tech); their Entra object ID is looked up now
  users.py list                     people, roles and last sign-in
  users.py remove EMAIL             remove a person and end their sessions
  users.py sessions                 open sessions
  users.py end-sessions [EMAIL]     end one person's sessions, or everyone's
  users.py emergency-link EMAIL     one-time 15-minute sign-in link for an admin, when Microsoft sign-in is down
  users.py audit [N]                the last N audit rows (default 30)

Run as deploy:  /srv/m365tool/venv/bin/python /srv/m365tool/app/users.py ...
"""
import getpass, json, re, sys, time, urllib.parse
import auth as AUTH
from m365lib import Token, http_get, iso, load_tenants, utcnow

GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
EMAIL = re.compile(r"^[^@\s]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
ACTOR = f"shell:{getpass.getuser()}"


def die(msg):
    print(msg, file=sys.stderr)
    sys.exit(1)


def find(email):
    r = AUTH.db().execute("SELECT * FROM users WHERE lower(email)=lower(?)", (email,)).fetchone()
    if not r:
        die(f"No user {email}. See: users.py list")
    return r


def lookup_entra(email):
    """The person's object ID and name in the console tenant, read with the collector's read-only app."""
    t = next(t for t in load_tenants() if t["tenant_id"] == AUTH.conf()["TENANT_ID"])
    tok = Token(t, "https://graph.microsoft.com/.default")
    v = email.replace("'", "''")
    qs = urllib.parse.urlencode({"$filter": f"userPrincipalName eq '{v}' or mail eq '{v}'",
                                 "$select": "id,displayName,userPrincipalName,accountEnabled", "$count": "true"},
                                quote_via=urllib.parse.quote)
    j, _ = http_get(tok, f"https://graph.microsoft.com/v1.0/users?{qs}", headers={"ConsistencyLevel": "eventual"})
    v = j.get("value", [])
    exact = [u for u in v if (u.get("userPrincipalName") or "").lower() == email.lower()]
    v = exact or v          # the sign-in name wins over a second account that only shares the mail address
    if len(v) != 1:
        for u in v:
            print(f"  {u.get('userPrincipalName')}  ({u.get('displayName')})", file=sys.stderr)
        die(f"{email}: {'no' if not v else len(v)} matching account(s) in the tenant. Use the sign-in address.")
    return v[0]


def main(a):
    if not a or a[0] in ("-h", "--help", "help"):
        print(__doc__.strip())
        return
    cmd, rest = a[0], a[1:]
    if cmd == "setup":
        if len(rest) != 1 or not GUID.match(rest[0]):
            die("usage: users.py setup CLIENT_ID   (the Application (client) ID of \"m365tool console\")")
        AUTH.save_conf({"CLIENT_ID": rest[0].lower()})
        AUTH.audit("setup", f"console client ID set to {rest[0].lower()}", email=ACTOR)
        print(f"Saved. Sign-in app {rest[0].lower()} in tenant {AUTH.conf()['TENANT_ID']}; ready={AUTH.ready()}")
    elif cmd == "add":
        if not rest or not EMAIL.match(rest[0]) or len(rest) > 2 or (len(rest) == 2 and rest[1] not in ("admin", "tech")):
            die("usage: users.py add EMAIL [admin|tech]   (customer viewers come with customer onboarding)")
        role = rest[1] if len(rest) == 2 else "tech"
        u = lookup_entra(rest[0])
        if not u.get("accountEnabled", True):
            die(f"{rest[0]} is disabled in Entra.")
        tid = AUTH.conf()["TENANT_ID"]
        old = AUTH.db().execute("SELECT id, role FROM users WHERE tenant_id=? AND object_id=?", (tid, u["id"])).fetchone()
        if old:
            AUTH.db().execute("UPDATE users SET role=?, disabled=0 WHERE id=?", (role, old["id"]))
            AUTH.audit("user.role", f"{u['userPrincipalName']}: {old['role']} -> {role}", email=ACTOR)
        else:
            AUTH.db().execute("INSERT INTO users (tenant_id, object_id, email, name, role, scope, added, added_by) VALUES (?,?,?,?,?,?,?,?)",
                              (tid, u["id"], u["userPrincipalName"], u.get("displayName"), role, "*", iso(utcnow()), ACTOR))
            AUTH.audit("user.add", f"{u['userPrincipalName']} as {role} (object ID {u['id']})", email=ACTOR)
        AUTH.db().commit()
        print(f"{u['userPrincipalName']} ({u.get('displayName')}) is now {AUTH.ROLE_NAMES[role]}. Object ID {u['id']}.")
    elif cmd == "list":
        rows = AUTH.db().execute("SELECT * FROM users ORDER BY role, email").fetchall()
        for r in rows:
            print(f"{r['email']:<40} {AUTH.ROLE_NAMES[r['role']]:<16} {'DISABLED ' if r['disabled'] else ''}"
                  f"last sign-in {r['last_signin'] or 'never'}  object {r['object_id']}")
        print(f"{len(rows)} user(s)")
    elif cmd == "remove":
        if len(rest) != 1:
            die("usage: users.py remove EMAIL")
        r = find(rest[0])
        n = AUTH.end_all(r["id"], "user removed")
        AUTH.db().execute("DELETE FROM users WHERE id=?", (r["id"],))
        AUTH.db().commit()
        AUTH.audit("user.remove", f"{r['email']} ({n} session(s) ended)", email=ACTOR)
        print(f"Removed {r['email']}; ended {n} session(s).")
    elif cmd == "sessions":
        now = time.time()
        rows = AUTH.db().execute("SELECT s.*, u.email FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.ended IS NULL "
                                 "ORDER BY s.last_seen DESC").fetchall()
        for r in rows:
            print(f"{r['email']:<40} via {r['via']:<10} started {int((now - r['created']) / 60)} min ago, "
                  f"last used {int((now - r['last_seen']) / 60)} min ago")
        print(f"{len(rows)} open session(s) (a session past its limit closes on its next use)")
    elif cmd == "end-sessions":
        r = find(rest[0]) if rest else None
        n = AUTH.end_all(r["id"] if r else None, "ended from the VM shell")
        AUTH.audit("sessions.end", f"{r['email'] if r else 'everyone'}: {n} ended", email=ACTOR)
        print(f"Ended {n} session(s).")
    elif cmd == "emergency-link":
        if len(rest) != 1:
            die("usage: users.py emergency-link EMAIL")
        r = find(rest[0])
        if r["role"] != "admin" or r["disabled"]:
            die("Emergency links are for enabled admins only.")
        link = AUTH.emergency_link(r["id"])
        AUTH.audit("emergency.create", f"for {r['email']}", email=ACTOR)
        print(f"One-time link for {r['email']}, valid 15 minutes (needs the SSH tunnel):\n{link}")
    elif cmd == "audit":
        n = int(rest[0]) if rest and rest[0].isdigit() else 30
        for r in reversed(AUTH.db().execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (n,)).fetchall()):
            print(f"{r['at']}  {r['action']:<18} {r['email'] or '-':<36} {r['detail'] or ''}")
    else:
        die(f"Unknown command {cmd}. Run users.py help")


if __name__ == "__main__":
    main(sys.argv[1:])
