"""m365tool icon pack, drawn as vector shapes so every size is sharp.

APP_SVG      the app icon: a shield holding an envelope, with a green check, on the navy tile used by our other tools.
             Served as /static/m365tool.svg (browser tab icon). tools/make_icons.py renders the PNG and .ico files
             in static/ from it.
SYMBOLS      small line icons on a 24 x 24 grid for the menus, tabs and message timeline. They are drawn in the
             text color, so they read on any background. page() puts them in every page once as an SVG sprite;
             icon(name) shows one.
"""
import html

APP_BODY = """<defs>
<linearGradient id="mt-tile" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#244A70"/><stop offset="1" stop-color="#18293B"/></linearGradient>
<linearGradient id="mt-shield" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#2DD4BF"/><stop offset="1" stop-color="#0F766E"/></linearGradient>
</defs>
<rect x="4" y="4" width="248" height="248" rx="52" fill="url(#mt-tile)" stroke="none"/>
<path d="M128 32 208 61v59c0 53-34 89-80 106C82 209 48 173 48 120V61z" fill="url(#mt-shield)" stroke="#F4F7FB" stroke-width="11" stroke-linejoin="round"/>
<rect x="82" y="94" width="92" height="64" rx="10" fill="#F4F7FB" stroke="none"/>
<path d="M89 102l39 29 39-29" fill="none" stroke="#1D4ED8" stroke-width="10" stroke-linecap="round" stroke-linejoin="round"/>
<circle cx="191" cy="191" r="39" fill="#2ECC71" stroke="#18293B" stroke-width="10"/>
<path d="M172 191l13 13 24-26" fill="none" stroke="#FFFFFF" stroke-width="12" stroke-linecap="round" stroke-linejoin="round"/>"""

APP_SVG = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256">{APP_BODY}</svg>'

SHIELD = "M12 3l8 3v6c0 5-3.5 8-8 9.5C7.5 20 4 17 4 12V6z"
CIRCLE = "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z"
MAIL = "M3 5h18v14H3z M3 6l9 7 9-7"
FOLDER = "M3 6h6l2 2h10v11H3z"

SYMBOLS = {
    # menus and pages
    "tenants": "M4 21V5a1 1 0 0 1 1-1h9a1 1 0 0 1 1 1v16 M15 9h4a1 1 0 0 1 1 1v11 M2.5 21h19 M8 8h3 M8 12h3 M8 16h3",
    "findings": "M12 3 2 20h20z M12 9.5v4.5 M12 17h.01",
    "mailthreat": "M21 11V5H3v14h10 M3 6l9 7 9-7 M19 15v3 M19 21h.01",
    "reports": "M4 20h16 M7 16v-5 M12 16V6 M17 16v-8",
    "alerts": "M6 16v-5a6 6 0 0 1 12 0v5l2 2H4z M10 21h4",
    "health": "M3 12h4l3-7 4 14 3-7h4",
    "settings": "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z M12 5a7 7 0 1 0 0 14 7 7 0 0 0 0-14z M12 2v3 M12 19v3 M2 12h3 M19 12h3 "
                "M4.9 4.9 7 7 M17 17l2.1 2.1 M4.9 19.1 7 17 M17 7l2.1-2.1",
    "about": CIRCLE + " M12 11v6 M12 7.5h.01",
    "back": "M20 12H4 M10 6l-6 6 6 6",
    # tenant tabs
    "overview": "M4 4h7v7H4z M13 4h7v7h-7z M4 13h7v7H4z M13 13h7v7h-7z",
    "users": "M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8z M2 21v-1a6 6 0 0 1 6-6h2a6 6 0 0 1 6 6v1 M16 3.5a4 4 0 0 1 0 7.5 M22 21v-1a6 6 0 0 0-4-5.6",
    "user": "M12 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8z M4 21v-1a7 7 0 0 1 7-7h2a7 7 0 0 1 7 7v1",
    "signins": "M14 4h5v16h-5 M3 12h11 M10 8l4 4-4 4",
    "activity": "M8 6h13 M8 12h13 M8 18h13 M3.5 6h.01 M3.5 12h.01 M3.5 18h.01",
    "roles": "M7.5 11a4.5 4.5 0 1 0 0 9 4.5 4.5 0 0 0 0-9z M10.7 12.3 20 3 M16 7l3 3 M13.5 9.5l2 2",
    "ca": SHIELD + " M9.5 12h5v4h-5z M10.5 12v-1.5a1.5 1.5 0 0 1 3 0V12",
    "licenses": "M3 7h18v3a2 2 0 0 0 0 4v3H3v-3a2 2 0 0 0 0-4z M14 7v10",
    "score": "M3.5 17a8.5 8.5 0 1 1 17 0 M12 17l4.5-5.5 M12 17h.01",
    "search": "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14z M16 16l5 5",
    "history": "M4 12a8 8 0 1 0 2.5-5.8 M4 4v4h4 M12 8v4.5l3 2",
    "gateway": "M4 4h16v6H4z M4 14h16v6H4z M8 7h.01 M8 17h.01 M12 7h4 M12 17h4",
    # report tabs
    "mfa": "M7 2h10v20H7z M11 18h2 M10 8h4v4h-4z",
    "groups": "M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8z M2 21v-1a6 6 0 0 1 6-6h2a6 6 0 0 1 6 6v1 M16 3.5a4 4 0 0 1 0 7.5 M22 21v-1a6 6 0 0 0-4-5.6",
    "changes": "M14 3H6v18h12V7z M14 3v4h4 M9 13h6 M9 17h4",
    "mail": MAIL,
    "mailflow": "M4 8h13 M14 5l3 3-3 3 M20 16H7 M10 13l-3 3 3 3",
    "threats": SHIELD + " M12 8v5 M12 16h.01",
    "inbox": "M3 13l3-8h12l3 8v6H3z M3 13h5l1 3h6l1-3h5",
    "files": FOLDER,
    "sharing": "M18 3a3 3 0 1 0 0 6 3 3 0 0 0 0-6z M6 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z M18 15a3 3 0 1 0 0 6 3 3 0 0 0 0-6z "
               "M8.6 10.7l6.8-3.4 M8.6 13.3l6.8 3.4",
    "teams": "M4 5h16v11H9l-5 4z M8 9h8 M8 12h5",
    "compliance": SHIELD + " M8.5 12l2.5 2.5 4.5-5",
    "audit": "M9 3h6v3H9z M9 4.5H5V21h14V4.5h-4 M8 11h8 M8 15h8 M8 19h5",
    # message timeline
    "sent": "M21 3 3 10.5l7 2.5 2.5 7z M10 13 21 3",
    "transport": "M4 12h16 M14 6l6 6-6 6",
    "verdict": SHIELD,
    "quarantine": CIRCLE + " M5.6 5.6l12.8 12.8",
    "sophos": SHIELD + " M9.5 9.5l5 5 M14.5 9.5l-5 5",
    "opened": "M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z",
    "moved": FOLDER + " M9 13.5h7 M13 10.5l3 3-3 3",
    "deleted": "M4 7h16 M9 7V4h6v3 M6 7l1 14h10l1-14 M10 11v6 M14 11v6",
    "purged": CIRCLE + " M9 9l6 6 M15 9l-6 6",
    "outside": CIRCLE + " M3 12h18 M12 3c3 3 3 15 0 18 M12 3c-3 3-3 15 0 18",
    "created": "M4 20l1-4L16 5l3 3L8 19z M14 7l3 3",
    "other": "M12 12h.01",
    # Settings sections
    "email": MAIL,
    "relay": "M4 4h16v6H4z M4 14h16v6H4z M8 7h.01 M8 17h.01",
    "cloud": "M7 18a4.5 4.5 0 0 1-.5-9 6 6 0 0 1 11.5 1.5A3.75 3.75 0 0 1 17.5 18z",
    "ai": "M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8z M19 16l.8 2.2L22 19l-2.2.8L19 22l-.8-2.2L16 19l2.2-.8z",
    "link": "M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7L11.5 7 M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1.5-1.5",
    "download": "M12 4v11 M7 10l5 5 5-5 M4 20h16",
}

# Report tab -> icon
CATEGORY_ICON = {
    "users": "user", "mfa": "mfa", "admins": "roles", "licenses": "licenses", "groups": "groups", "signins": "signins",
    "ca": "ca", "entra_audit": "changes", "exchange": "mail", "mailflow": "mailflow", "threats": "threats",
    "mail_audit": "inbox", "sharepoint": "files", "sharing": "sharing", "teams": "teams", "compliance": "compliance",
    "audit": "audit", "score": "score", "tenant": "tenants",
}


def sprite():
    """Every icon as an SVG <symbol>, put once at the top of each page."""
    syms = "".join(f'<symbol id="i-{k}" viewBox="0 0 24 24"><path d="{v}"/></symbol>' for k, v in SYMBOLS.items())
    return (f'<svg xmlns="http://www.w3.org/2000/svg" style="position:absolute;width:0;height:0;overflow:hidden" aria-hidden="true" focusable="false">'
            f'<symbol id="i-app" viewBox="0 0 256 256">{APP_BODY}</symbol>{syms}</svg>')


def icon(name, cls="i", label=None):
    """One icon. With a label, screen readers read it; without one, it is decoration next to text."""
    name = name if name in SYMBOLS or name == "app" else "other"
    a11y = f' role="img" aria-label="{html.escape(label)}"' if label else ' aria-hidden="true"'
    return f'<svg class="{cls}"{a11y}><use href="#i-{name}"/></svg>'
