#!/usr/bin/env python3
"""Dashboard users: the functions behind Settings > Users, and the same from the VM shell (the break-glass path).

  users.py setup-code               a one-time code for the first-run setup page (only while there is no admin)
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
from m365lib import Token, db as cdb, http_get, iso, load_tenants, show, utcnow

GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
EMAIL = re.compile(r"^[^@\s]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
ACTOR = f"shell:{getpass.getuser()}"


class Problem(Exception):
    """The message is safe to show."""


def die(msg):
    print(msg, file=sys.stderr)
    sys.exit(1)


def find(email):
    r = AUTH.db().execute("SELECT * FROM users WHERE lower(email)=lower(?)", (email,)).fetchone()
    if not r:
        die(f"No user {email}. See: users.py list")
    return r


# ---------- the directory (read with the collector's read-only app) ----------
SELECT = "id,displayName,userPrincipalName,mail,accountEnabled,userType"


def _graph(path, headers=None):
    t = next((t for t in load_tenants() if t["tenant_id"] == AUTH.conf()["TENANT_ID"]), None)
    if not t:
        raise Problem("Your own tenant is not connected yet, so its people cannot be looked up. Connect it under Settings > Tenants.")
    try:
        return http_get(Token(t, "https://graph.microsoft.com/.default"), "https://graph.microsoft.com/v1.0" + path, headers=headers, tries=2)[0]
    except Exception as ex:
        if "HTTP 404" in str(ex):
            return None
        raise Problem(f"The directory could not be read: {str(ex)[:200]}")


def by_address(email):
    """People whose sign-in name or mail address is exactly this, asked live. An exact sign-in name wins."""
    v = email.replace("'", "''")
    qs = urllib.parse.urlencode({"$filter": f"userPrincipalName eq '{v}' or mail eq '{v}'", "$select": SELECT, "$count": "true"},
                                quote_via=urllib.parse.quote)
    got = (_graph(f"/users?{qs}", {"ConsistencyLevel": "eventual"}) or {}).get("value", [])
    return [u for u in got if (u.get("userPrincipalName") or "").lower() == email.lower()] or got


def search(text, limit=20):
    """People in our own tenant matching a name or address: the hourly copy first, then Microsoft for a full address."""
    t = " ".join(text.lower().split())
    row = cdb(readonly=True).execute("SELECT data FROM snapshots WHERE tenant_id=? AND kind='users' AND ok=1",
                                     (AUTH.conf()["TENANT_ID"],)).fetchone()
    hits = [u for u in (json.loads(row[0]) if row else [])
            if any(t in (u.get(k) or "").lower() for k in ("displayName", "userPrincipalName", "mail"))] if t else []
    if not hits and EMAIL.match(text):
        hits = by_address(text)
    hits.sort(key=lambda u: (not u.get("accountEnabled"), (u.get("displayName") or "").lower()))
    return hits[:limit], len(hits)


def why_not(u):
    """Why this account cannot be added, or None."""
    if not u.get("accountEnabled", True):
        return "Disabled in Entra"
    if u.get("userType") == "Guest":
        return "Guest account"
    return None


# ---------- changes: every one is audited; the last admin cannot be lost ----------

def _guard_last_admin(c, uid):
    if not c.execute("SELECT 1 FROM users WHERE role='admin' AND disabled=0 AND id<>? LIMIT 1", (uid,)).fetchone():
        raise Problem("This is the only admin. Make someone else an admin first.")


def _change(fn):
    """Run fn(connection) as one transaction, so two admins cannot demote each other at the same moment."""
    c = AUTH.db()
    c.execute("BEGIN IMMEDIATE")
    try:
        r = fn(c)
        c.commit()
        return r
    except BaseException:
        c.rollback()
        raise


def add(object_id, role, by, **who):
    """Add someone by Entra object ID; the account is read live. `who` goes to the audit log (user=, ip= or email=)."""
    if role not in ("admin", "tech"):
        raise Problem("Choose Admin or Tech.")
    if not GUID.match(object_id or ""):
        raise Problem("Pick a person from the search results.")
    u = _graph(f"/users/{object_id}?$select={SELECT}")
    if not u:
        raise Problem("That account is no longer in the directory.")
    if why_not(u):
        raise Problem(f"{u.get('userPrincipalName')} cannot be added: {why_not(u).lower()}.")
    tid = AUTH.conf()["TENANT_ID"]

    def go(c):
        if c.execute("SELECT 1 FROM users WHERE tenant_id=? AND object_id=?", (tid, u["id"])).fetchone():
            raise Problem(f"{u['userPrincipalName']} is already a user. Change the role in the list instead.")
        c.execute("INSERT INTO users (tenant_id, object_id, email, name, role, scope, added, added_by) VALUES (?,?,?,?,?,?,?,?)",
                  (tid, u["id"], u["userPrincipalName"], u.get("displayName"), role, "*", iso(utcnow()), by))
    _change(go)
    AUTH.audit("user.add", f"{u['userPrincipalName']} as {role} (object ID {u['id']})", **who)
    return u


def get(uid):
    r = AUTH.db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not r:
        raise Problem("That user is no longer on the list.")
    return r


def set_role(uid, role, **who):
    if role not in ("admin", "tech"):
        raise Problem("Choose Admin or Tech.")
    r = get(uid)

    def go(c):
        if role != "admin":
            _guard_last_admin(c, uid)
        c.execute("UPDATE users SET role=?, disabled=0 WHERE id=?", (role, uid))
    _change(go)
    AUTH.audit("user.role", f"{r['email']}: {r['role']} -> {role}", **who)
    return r


def remove(uid, **who):
    r = get(uid)

    def go(c):
        _guard_last_admin(c, uid)
        c.execute("DELETE FROM emergency WHERE user_id=?", (uid,))      # row IDs can be reused: leave nothing behind
        n = c.execute("UPDATE sessions SET ended=?, end_reason='user removed' WHERE user_id=? AND ended IS NULL", (time.time(), uid)).rowcount
        c.execute("DELETE FROM users WHERE id=?", (uid,))
        return n
    n = _change(go)
    AUTH.audit("user.remove", f"{r['email']} ({n} session(s) ended)", **who)
    return r, n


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
        v = by_address(rest[0])
        if len(v) != 1:
            for u in v:
                print(f"  {u.get('userPrincipalName')}  ({u.get('displayName')})", file=sys.stderr)
            die(f"{rest[0]}: {'no' if not v else len(v)} matching account(s) in the tenant. Use the sign-in address.")
        old = AUTH.db().execute("SELECT id FROM users WHERE tenant_id=? AND object_id=?", (AUTH.conf()["TENANT_ID"], v[0]["id"])).fetchone()
        if old:
            set_role(old["id"], role, email=ACTOR)
        else:
            add(v[0]["id"], role, ACTOR, email=ACTOR)
        print(f"{v[0]['userPrincipalName']} ({v[0].get('displayName')}) is now {AUTH.ROLE_NAMES[role]}. Object ID {v[0]['id']}.")
    elif cmd == "list":
        rows = AUTH.db().execute("SELECT * FROM users ORDER BY role, email").fetchall()
        for r in rows:
            print(f"{r['email']:<40} {AUTH.ROLE_NAMES[r['role']]:<16} {'DISABLED ' if r['disabled'] else ''}"
                  f"last sign-in {r['last_signin'] or 'never'}  object {r['object_id']}")
        print(f"{len(rows)} user(s)")
    elif cmd == "remove":
        if len(rest) != 1:
            die("usage: users.py remove EMAIL")
        r, n = remove(find(rest[0])["id"], email=ACTOR)
        print(f"Removed {r['email']}; ended {n} session(s).")
    elif cmd == "setup-code":
        import onboard
        c = AUTH.conf()
        onboard.make_cert(c["CERT_KEY"], c["CERT_CRT"], "m365tool console")
        onboard.make_cert()
        try:
            print(f"Setup code: {AUTH.new_setup_code()}\nOpen http://localhost:8443/setup and type it there. It works once, for 60 minutes.")
        except ValueError as ex:
            die(str(ex))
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
            print(f"{show(r['at'])}  {r['action']:<18} {r['email'] or '-':<36} {r['detail'] or ''}")
    else:
        die(f"Unknown command {cmd}. Run users.py help")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Problem as ex:
        die(str(ex))
