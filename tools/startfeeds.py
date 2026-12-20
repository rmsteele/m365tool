#!/usr/bin/env python3
"""One-time setup per tenant: start the 4 Management Activity API feed subscriptions, then list them.

Starting a feed changes no tenant data; it tells Microsoft to queue audit content for this app.
Run from the app folder: python3 tools/startfeeds.py
"""
import json, os, sys, urllib.error, urllib.request
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from m365lib import Token, http_get, load_tenants

for t in load_tenants():
    tok = Token(t, "https://manage.office.com/.default")
    base = f"https://manage.office.com/api/v1.0/{t['tenant_id']}/activity/feed"
    for ct in ["Audit.AzureActiveDirectory", "Audit.Exchange", "Audit.SharePoint", "Audit.General"]:
        req = urllib.request.Request(f"{base}/subscriptions/start?contentType={ct}", data=b"", method="POST",
                                     headers={"Authorization": f"Bearer {tok.get()}", "Content-Length": "0"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                print(f"START {ct}: HTTP {r.status} {json.load(r).get('status')}")
        except urllib.error.HTTPError as e:
            print(f"START {ct}: HTTP {e.code} {e.read().decode(errors='replace')[:200]}")
    subs, _ = http_get(tok, f"{base}/subscriptions/list")
    print("LIST:", ", ".join(f'{s["contentType"]}={s["status"]}' for s in subs))
