#!/usr/bin/env python3
"""Email check: is this email phishing, malware, spam or fine? Built for "a customer forwarded me a suspicious email".

Input: an .eml or .msg file (dragged out of Outlook), or headers + text pasted from Outlook.
Steps:
  1. parse + static scan   in a child process with memory/CPU limits (the file may be hostile): headers, body, links,
                           attachments (true file type, macros, scripts, PDF actions, archives, HTML smuggling)
  2. ClamAV                every attachment and the whole file, through the local clamd socket (INSTREAM)
  3. lookups               DNS (SPF/DMARC/MX), domain age (RDAP), VirusTotal (hash, URL and domain lookups only;
                           never uploads), Google Safe Browsing, urlscan.io search (never submits a scan)
  4. AI verdict            Claude, with the recipient's identity pseudonymized; sender, links and headers as-is
  5. report + reply        technician report, block-list commands, reporting steps, customer email, Outlook drafts

Nothing is ever opened, rendered or run. Links are never visited. Read-only toward every tenant.

  emailcheck.py check <file> [reply-to]   run a check from the command line (prints the result JSON)
  emailcheck.py prune                     delete stored originals older than EMAILCHECK_KEEP_DAYS
"""
import base64, collections, concurrent.futures, datetime as dt, email, email.header, email.policy, email.utils, hashlib, html, html.parser, io, ipaddress
import json, logging, os, re, shutil, socket, struct, subprocess, sys, threading, time, urllib.error, urllib.parse
import urllib.request, zipfile
from m365lib import ROOT, db, iso, show_mail_date, utcnow

log = logging.getLogger("emailcheck")
STORE = f"{ROOT}/state/emailcheck"
CLAMD = "/var/run/clamav/clamd.ctl"
MAX_UPLOAD = 35 * 1024 * 1024
OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

SCHEMA = """
CREATE TABLE IF NOT EXISTS email_checks (id INTEGER PRIMARY KEY AUTOINCREMENT, created TEXT, status TEXT, stage TEXT,
    filename TEXT, size INTEGER, sha256 TEXT, mode TEXT, subject TEXT, sender TEXT, reporter TEXT, reply_to TEXT,
    tenant_id TEXT, verdict TEXT, confidence TEXT, risk TEXT, result TEXT, ai_sent TEXT, ai_mapping TEXT,
    ai_cost REAL, error TEXT, drafts TEXT);
"""


def prepare(conn):
    conn.executescript(SCHEMA)
    conn.commit()


# ================================================================ child process: parse + static scan
DANGEROUS_EXT = {"exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "ps1", "psm1",
                 "lnk", "msi", "msp", "dll", "cpl", "jar", "reg", "iso", "img", "vhd", "vhdx", "one", "onepkg", "appx",
                 "msix", "application", "gadget", "inf", "scf", "url", "library-ms", "settingcontent-ms", "xll", "chm",
                 "svg", "html", "htm", "shtml", "xhtml", "mht", "mhtml"}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xltm", "xlam", "ppam", "ppsm", "sldm", "doc", "xls", "ppt", "dot", "xlt", "xlsb"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tgz", "tar", "bz2", "xz", "cab", "ace", "arj", "lzh", "z", "uue"}
EXT_TYPES = {"pdf": ("application/pdf",), "docx": ("application/vnd.openxmlformats", "application/zip", "application/octet-stream"),
             "xlsx": ("application/vnd.openxmlformats", "application/zip", "application/octet-stream"),
             "pptx": ("application/vnd.openxmlformats", "application/zip", "application/octet-stream"),
             "doc": ("application/msword", "application/x-ole-storage", "application/CDFV2", "application/vnd.ms-office"),
             "xls": ("application/vnd.ms-excel", "application/x-ole-storage", "application/CDFV2", "application/vnd.ms-office"),
             "jpg": ("image/jpeg",), "jpeg": ("image/jpeg",), "png": ("image/png",), "gif": ("image/gif",),
             "txt": ("text/",), "csv": ("text/", "application/csv"), "zip": ("application/zip",)}
URL_RX = re.compile(r"""(?i)\b((?:https?|hxxps?)://[^\s<>"'\])}]+|www\.[a-z0-9-]+(?:\.[a-z0-9-]+)+[^\s<>"'\])}]*)""")


class _HTML(html.parser.HTMLParser):
    """Collects links (with their visible text), forms, scripts, remote images and visible text. Never renders."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.forms, self.scripts, self.iframes, self.imgs, self.meta_refresh = [], [], 0, 0, [], []
        self.text, self._a, self._skip = [], None, 0

    def handle_starttag(self, tag, attrs):
        d = {k.lower(): (v or "") for k, v in attrs}
        if tag == "a" and d.get("href"):
            self._a = [d["href"].strip(), []]
        elif tag == "form":
            self.forms.append(d.get("action", ""))
        elif tag == "script":
            self.scripts += 1
            self._skip += 1
            if d.get("src"):
                self.links.append((d["src"], "(script source)"))
        elif tag == "style":
            self._skip += 1
        elif tag == "iframe":
            self.iframes += 1
            if d.get("src"):
                self.links.append((d["src"], "(frame)"))
        elif tag == "img" and d.get("src", "").lower().startswith("http"):
            self.imgs.append(d["src"])
        elif tag == "meta" and d.get("http-equiv", "").lower() == "refresh":
            self.meta_refresh.append(d.get("content", ""))
        elif tag in ("br", "p", "div", "tr", "li"):
            self.text.append("\n")

    def handle_endtag(self, tag):
        if tag == "a" and self._a:
            self.links.append((self._a[0], " ".join("".join(self._a[1]).split())[:200]))
            self._a = None
        elif tag in ("script", "style") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if self._skip:
            return
        if self._a is not None:
            self._a[1].append(data)
        self.text.append(data)


def html_scan(s):
    p = _HTML()
    try:
        p.feed(s[:3_000_000])
    except Exception:
        pass
    text = re.sub(r"[ \t\r\f\v]+", " ", "".join(p.text))
    text = re.sub(r"\n\s*\n+", "\n\n", text).strip()
    return {"links": p.links, "forms": p.forms, "scripts": p.scripts, "iframes": p.iframes, "remote_images": len(p.imgs),
            "meta_refresh": p.meta_refresh, "text": text}


def _decode(b, cs=None):
    for enc in (cs, "utf-8", "cp1252", "latin-1"):
        if not enc:
            continue
        try:
            return b.decode(enc)
        except (LookupError, UnicodeDecodeError):
            continue
    return b.decode("utf-8", "replace")


def parse_eml(raw):
    m = email.message_from_bytes(raw, policy=email.policy.default)
    out = {"source": "eml", "headers": [], "text": "", "html": "", "attachments": []}
    for k, v in m.raw_items():
        out["headers"].append((k, _hdr(v)))

    def walk(part):
        ct = part.get_content_type()
        if part.is_multipart() and ct != "message/rfc822":
            for p in part.iter_parts():
                walk(p)
            return
        disp = (part.get_content_disposition() or "").lower()
        fname = part.get_filename()
        if ct == "message/rfc822":
            inner = part.get_payload()
            inner = inner[0] if isinstance(inner, list) and inner else inner
            data = inner.as_bytes() if hasattr(inner, "as_bytes") else b""
            out["attachments"].append({"name": fname or "attached-email.eml", "ctype": ct, "data": data, "is_email": True})
            return
        try:
            payload = part.get_payload(decode=True) or b""
        except Exception:
            payload = b""
        if ct in ("text/plain", "text/html") and disp != "attachment" and not fname:
            s = _decode(payload, part.get_content_charset())
            if ct == "text/plain" and not out["text"]:
                out["text"] = s
            elif ct == "text/html" and not out["html"]:
                out["html"] = s
            return
        out["attachments"].append({"name": fname or f"part.{ct.split('/')[-1]}", "ctype": ct, "data": payload,
                                   "inline": disp == "inline", "is_email": fname is not None and fname.lower().endswith((".eml", ".msg"))})
    walk(m)
    return out


def _hdr(v):
    """Decode RFC 2047 words in a raw header value."""
    try:
        return str(email.header.make_header(email.header.decode_header(str(v))))
    except Exception:
        return str(v)


def parse_msg(raw):
    import extract_msg
    from extract_msg.enums import AttachmentType
    m = extract_msg.openMsg(raw, delayAttachments=False)
    out = {"source": "msg", "headers": [], "text": "", "html": "", "attachments": []}
    try:
        h = m.header
        if h is not None:
            out["headers"] = [(k, _hdr(v)) for k, v in h.items()]
    except Exception:
        pass
    if not out["headers"]:      # never sent through a server (a draft): only what Outlook stored
        for k, v in (("From", m.sender), ("To", m.to), ("Cc", m.cc), ("Subject", m.subject), ("Date", m.date),
                     ("Message-ID", getattr(m, "messageId", None))):
            if v:
                out["headers"].append((k, str(v)))
        out["no_transport_headers"] = True
    try:
        out["text"] = m.body or ""
    except Exception:
        pass
    try:
        hb = m.htmlBody
        out["html"] = _decode(hb) if isinstance(hb, bytes) else (hb or "")
    except Exception:
        pass
    for att in m.attachments:
        name = getattr(att, "longFilename", None) or getattr(att, "shortFilename", None) or getattr(att, "displayName", None) or "attachment"
        try:
            if att.type in (AttachmentType.MSG, AttachmentType.SIGNED_EMBEDDED):
                data = att.data.exportBytes()
                out["attachments"].append({"name": name if "." in name else name + ".msg", "ctype": "application/vnd.ms-outlook",
                                           "data": data, "is_email": True})
            else:
                data = att.data if isinstance(att.data, bytes) else b""
                out["attachments"].append({"name": name, "ctype": getattr(att, "mimetype", None) or "application/octet-stream",
                                           "data": data, "inline": bool(getattr(att, "hidden", False))})
        except Exception as ex:
            out["attachments"].append({"name": name, "ctype": "?", "data": b"", "error": f"could not read: {ex}"[:200]})
    m.close()
    return out


def parse_paste(raw):
    """Text pasted from Outlook: usually the internet headers, then (after a blank line) the message text. Either may be missing."""
    s = _decode(raw).replace("\r\n", "\n").replace("\r", "\n").lstrip("\ufeff")
    lines = s.split("\n")
    hdr_rx = re.compile(r"^[A-Za-z0-9-]{2,60}:\s")
    if lines and hdr_rx.match(lines[0]) and any(re.match(r"(?i)^(received|from|subject|authentication-results|message-id):", l) for l in lines[:400]):
        # header block runs to the first blank line that is followed by a non-header line
        i = 0
        while i < len(lines) and lines[i].strip():
            i += 1
        head, body = "\n".join(lines[:i]), "\n".join(lines[i + 1:])
        m = email.message_from_string(head + "\n\n", policy=email.policy.default)
        out = {"source": "paste", "headers": [(k, _hdr(v)) for k, v in m.raw_items()], "text": body.strip(), "html": "", "attachments": []}
    else:
        out = {"source": "paste", "headers": [], "text": s.strip(), "html": "", "attachments": [], "no_headers": True}
    if re.search(r"(?is)<html|<body|<a\s+href", out["text"]):
        out["html"], out["text"] = out["text"], ""
    return out


def parse_any(raw, filename):
    fn = (filename or "").lower()
    if raw[:8] == OLE_MAGIC or fn.endswith(".msg"):
        return parse_msg(raw)
    if fn.endswith(".eml") or re.match(rb"(?i)^(received|return-path|x-[a-z0-9-]+|delivered-to|from|mime-version|date|arc-[a-z-]+|dkim-signature|authentication-results):",
                                         raw.lstrip()[:200]) and b"\n\n" in raw.replace(b"\r\n", b"\n")[:200000] and not fn.endswith(".txt"):
        return parse_eml(raw)
    return parse_paste(raw)


def file_type(data):
    try:
        r = subprocess.run(["file", "-b", "--mime-type", "-"], input=data[:4_000_000], capture_output=True, timeout=20)
        mime = r.stdout.decode().strip()
        r2 = subprocess.run(["file", "-b", "-"], input=data[:4_000_000], capture_output=True, timeout=20)
        return mime, r2.stdout.decode().strip()[:160]
    except Exception:
        return "?", "?"


def office_scan(name, data, res):
    try:
        import msoffcrypto
        of = msoffcrypto.OfficeFile(io.BytesIO(data))
        if of.is_encrypted():
            res["flags"].append(("High", "Password-protected Office file: scanners cannot look inside. A common way to sneak malware past filters."))
    except Exception:
        pass
    try:
        from oletools.olevba import VBA_Parser
        vp = VBA_Parser(name, data=data)
        if vp.detect_vba_macros():
            found = vp.analyze_macros() or []
            kinds = collections.defaultdict(list)
            for typ, kw, desc in found:
                kinds[typ].append(f"{kw}: {desc}"[:160])
            res["macros"] = {k: v[:12] for k, v in kinds.items()}
            auto = "AutoExec" in kinds
            sus = "Suspicious" in kinds
            res["flags"].append(("Critical" if auto and sus else "High",
                                 "Contains VBA macros" + (" that run automatically when opened" if auto else "") +
                                 (" with suspicious actions (download, run, shell, obfuscation)" if sus else "") + "."))
        if getattr(vp, "contains_xlm_macros", False) or (hasattr(vp, "detect_xlm_macros") and vp.detect_xlm_macros()):
            res["flags"].append(("High", "Contains Excel 4.0 (XLM) macros, a favourite of malware droppers."))
        vp.close()
    except Exception as ex:
        res["notes"].append(f"macro scan: {str(ex)[:120]}")


def ooxml_scan(data, res):
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except Exception:
        return
    text = []
    for info in z.infolist()[:400]:
        n = info.filename
        if info.file_size > 20_000_000:
            continue
        if n.endswith(".rels"):
            x = z.read(info).decode("utf-8", "replace")
            for tgt in re.findall(r'Target="([^"]+)"[^>]*TargetMode="External"', x):
                if re.match(r"(?i)https?:|\\\\|file:|mhtml:", tgt):
                    res["urls"].append(tgt)
                    if "attachedTemplate" in x or "oleObject" in x or "frame" in x.lower():
                        res["flags"].append(("High", f"Loads something from outside the file when opened (remote template/object): {tgt[:120]}"))
        if re.search(r"(?i)(oleObject|activeX)\d*\.bin$", n):
            res["flags"].append(("Medium", f"Embedded object inside the document ({n.split('/')[-1]})."))
        if n.endswith("vbaProject.bin"):
            office_scan("vbaProject.bin", z.read(info), res)
        if n in ("word/document.xml", "ppt/slides/slide1.xml", "xl/sharedStrings.xml"):
            x = z.read(info).decode("utf-8", "replace")
            res["urls"] += re.findall(r'https?://[^"<\s]+', x)[:30]
            text.append(re.sub(r"<[^>]+>", " ", x))
    if text:
        res["text"] = " ".join(" ".join(text).split())[:3000]


def pdf_scan(data, res):
    s = data[:30_000_000]
    keys = {b"/JavaScript": "runs JavaScript", b"/JS": None, b"/OpenAction": "does something as soon as it opens",
            b"/AA": "has automatic actions", b"/Launch": "can launch a program", b"/EmbeddedFile": "carries an embedded file",
            b"/RichMedia": "has embedded Flash/media", b"/SubmitForm": "can submit a form", b"/XFA": "has an XFA form"}
    seen = [desc for k, desc in keys.items() if desc and re.search(re.escape(k) + rb"[\s/<(\[]", s)]
    if b"/Encrypt" in s:
        res["notes"].append("PDF is encrypted (may still open without a password).")
    for desc in seen:
        sev = "High" if any(w in desc for w in ("JavaScript", "launch", "embedded file")) else "Medium"
        res["flags"].append((sev, f"PDF {desc}."))
    uris = [u.decode("latin-1") for u in re.findall(rb"/URI\s*\(([^)]{4,800})\)", s)]
    res["urls"] += uris[:40]
    pages = len(re.findall(rb"/Type\s*/Page[^s]", s))
    if pages and pages <= 2 and uris:
        res["notes"].append(f"{pages}-page PDF with {len(uris)} link(s): typical of 'click here to view the document' lures.")


def archive_scan(name, data, res, depth):
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except Exception:
        res["notes"].append("Archive could not be opened here; ClamAV still scans it.")
        return
    infos = z.infolist()
    res["archive"] = [{"name": i.filename[:200], "size": i.file_size, "encrypted": bool(i.flag_bits & 1)} for i in infos[:100]]
    if any(i.flag_bits & 1 for i in infos):
        res["flags"].append(("High", "Password-protected archive: no scanner can look inside. Attackers use this, with the password in the email text, to slip malware past filters."))
    total = 0
    for i in infos[:50]:
        ext = i.filename.rsplit(".", 1)[-1].lower() if "." in i.filename else ""
        if ext in DANGEROUS_EXT:
            res["flags"].append(("High", f"Archive contains a risky file type: {i.filename[:120]}"))
        if depth < 2 and not (i.flag_bits & 1) and i.file_size < 15_000_000 and total < 60_000_000:
            total += i.file_size
            try:
                inner = z.read(i)
            except Exception:
                continue
            if i.compress_size and i.file_size / max(1, i.compress_size) > 200:
                res["flags"].append(("Medium", f"Unusually high compression in {i.filename[:80]} (zip-bomb pattern)."))
                continue
            res["children"].append(static_one(i.filename, "", inner, depth + 1))


def static_one(name, ctype, data, depth=0):
    sha = hashlib.sha256(data).hexdigest()
    mime, desc = file_type(data)
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    res = {"name": name, "declared": ctype, "size": len(data), "sha256": sha, "mime": mime, "type": desc, "ext": ext,
           "flags": [], "notes": [], "urls": [], "children": [], "macros": {}}
    if not data:
        res["notes"].append("Empty or unreadable attachment.")
        return res
    parts = name.lower().split(".")
    if len(parts) >= 3 and parts[-1] in DANGEROUS_EXT and parts[-2] in ("pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt", "zip"):
        res["flags"].append(("Critical", f"Double extension hides the real type: {name}"))
    if re.search("[\u202e\u202d\u200f]", name):
        res["flags"].append(("Critical", "File name uses a hidden right-to-left character to disguise its extension."))
    if ext in DANGEROUS_EXT:
        sev = "High" if ext in ("html", "htm", "shtml", "xhtml", "svg", "mht", "mhtml") else "Critical"
        res["flags"].append((sev, f".{ext} attachments are rarely legitimate in email and are a common malware or phishing-page carrier."))
    if mime.startswith(("application/x-dosexec", "application/x-msdownload", "application/x-executable", "application/vnd.microsoft.portable-executable")):
        res["flags"].append(("Critical", f"This is a Windows program ({desc[:60]}), whatever its name says."))
    if ext in EXT_TYPES and mime != "?" and not any(mime.startswith(t) for t in EXT_TYPES[ext]):
        res["flags"].append(("High", f"Named .{ext} but the content is {mime}: the extension does not match the real file type."))
    if mime in ("application/x-ole-storage", "application/CDFV2", "application/msword", "application/vnd.ms-excel",
                "application/vnd.ms-powerpoint", "application/vnd.ms-office") or ext in MACRO_EXT:
        office_scan(name, data, res)
    if mime.startswith("application/vnd.openxmlformats") or ext in ("docx", "xlsx", "pptx", "docm", "xlsm", "pptm"):
        ooxml_scan(data, res)
        if ext in ("docm", "xlsm", "pptm") or mime.endswith("macroEnabled.12"):
            office_scan(name, data, res)
    if mime == "text/rtf" or ext == "rtf" or data[:5] == b"{\\rtf":
        try:
            from oletools import rtfobj
            p = rtfobj.RtfObjParser(data)
            p.parse()
            if p.objects:
                exploit = any(getattr(o, "is_ole", False) and "equation" in (getattr(o, "class_name", b"") or b"").decode("latin-1", "replace").lower()
                              for o in p.objects)
                res["flags"].append(("Critical" if exploit else "High",
                                     f"RTF file with {len(p.objects)} embedded object(s)" + (" including an Equation Editor object (known exploit)" if exploit else "") + "."))
        except Exception as ex:
            res["notes"].append(f"rtf scan: {str(ex)[:100]}")
    if mime == "application/pdf" or data[:5] == b"%PDF-":
        pdf_scan(data, res)
    if mime in ("application/zip",) and ext not in ("docx", "xlsx", "pptx", "docm", "xlsm", "pptm"):
        archive_scan(name, data, res, depth)
    elif ext in ARCHIVE_EXT or mime in ("application/x-rar", "application/x-7z-compressed", "application/vnd.ms-cab-compressed",
                                        "application/x-iso9660-image"):
        res["notes"].append("Container format not unpacked here; ClamAV scans inside it.")
        if mime == "application/x-iso9660-image" or ext in ("iso", "img"):
            res["flags"].append(("Critical", "Disk image attachment: a common way to deliver malware past Mark-of-the-Web protections."))
    if mime in ("text/html", "image/svg+xml") or ext in ("html", "htm", "svg", "shtml", "xhtml"):
        s = _decode(data)
        h = html_scan(s)
        res["urls"] += [u for u, _ in h["links"]][:40] + h["forms"]
        if h["forms"]:
            res["flags"].append(("Critical", "Attachment contains a web form: typical of a fake sign-in page carried inside the email."))
        if re.search(r"(?i)atob\(|fromCharCode|unescape\(|eval\(|document\.write\(|window\.location|location\.href|msSaveOrOpenBlob|createObjectURL", s):
            res["flags"].append(("High", "Attachment runs script that decodes or redirects (HTML smuggling / redirect to a phishing site)."))
        if re.search(r"[A-Za-z0-9+/]{4000,}={0,2}", s):
            res["flags"].append(("High", "Attachment carries a large hidden encoded blob (HTML smuggling)."))
        res["text"] = h["text"][:2000]
    if mime.startswith("text/") and "text" not in res:
        res["text"] = _decode(data)[:2000]
    if mime.startswith("image/"):
        res["notes"].append("Image: not read for text or QR codes. Check by eye whether it shows a QR code or a 'click here' button.")
    res["urls"] = list(dict.fromkeys(u.strip() for u in res["urls"] if u and len(u) < 2000))[:60]
    return res


def static_main(workdir):
    """Child process entry: read workdir/original + meta.json, write workdir/static.json."""
    meta = json.load(open(os.path.join(workdir, "meta.json")))
    raw = open(os.path.join(workdir, "original"), "rb").read()
    msg = parse_any(raw, meta["filename"])
    mode = meta.get("mode") or "auto"
    wrapper = None
    inner = [a for a in msg["attachments"] if a.get("is_email") and a.get("data")]
    if inner and mode != "outer":
        a0 = inner[0]
        try:
            sub = parse_any(a0["data"], a0["name"])
            ext = ".msg" if a0["data"][:8] == OLE_MAGIC else ".eml"
            with open(os.path.join(workdir, "suspect" + ext), "wb") as f:
                f.write(a0["data"])
            wrapper = {"headers": msg["headers"], "text": (msg["text"] or html_scan(msg["html"])["text"] if msg["html"] else msg["text"])[:3000],
                       "attachment_name": a0["name"], "other_attached_emails": len(inner) - 1}
            msg = sub
        except Exception as ex:
            wrapper = {"error": f"could not open the attached email: {ex}"[:200]}
    os.makedirs(os.path.join(workdir, "att"), exist_ok=True)
    atts = []
    for i, a in enumerate(msg["attachments"][:40]):
        data = a.get("data") or b""
        r = static_one(a["name"], a.get("ctype", ""), data)
        r["inline"] = bool(a.get("inline"))
        r["is_email"] = bool(a.get("is_email"))
        if a.get("error"):
            r["notes"].append(a["error"])
        if a.get("is_email") and data:
            try:
                sub = parse_any(data, a["name"])
                hs = dict((k.lower(), v) for k, v in sub["headers"])
                r["notes"].append(f'Attached email from {hs.get("from", "?")}, subject "{hs.get("subject", "?")}"')
                r["urls"] = [u for u, _, _ in extract_links(sub)][:20]
                r["flags"].append(("Info", "An email attached to this email: drop it in on its own to check it fully."))
            except Exception:
                pass
        p = os.path.join(workdir, "att", f"{i}.bin")
        with open(p, "wb") as f:
            f.write(data)
        r["file"] = p
        atts.append(r)
    out = {"source": msg["source"], "headers": msg["headers"][:400], "text": (msg["text"] or "")[:200_000],
           "html": (msg["html"] or "")[:3_000_000], "attachments": atts, "wrapper": wrapper,
           "no_headers": bool(msg.get("no_headers")), "no_transport_headers": bool(msg.get("no_transport_headers")),
           "attached_email_count": len(inner)}
    with open(os.path.join(workdir, "static.json"), "w") as f:
        json.dump(out, f)


def extract_links(msg):
    """[(url, shown text, where)] from HTML and plain text."""
    links = []
    if msg.get("html"):
        h = html_scan(msg["html"])
        links += [(u, t, "link") for u, t in h["links"]] + [(f, "(form)", "form") for f in h["forms"] if f]
    txt = msg.get("text") or ""
    refanged = re.sub(r"(?i)\[\.\]|\(\.\)|\[dot\]|\{\.\}", ".", txt)     # "evil[.]com" as written in abuse reports
    for u in URL_RX.findall(refanged):
        u = u.rstrip(".,;:!?")
        defanged = u.lower().startswith("hxxp") or (u not in txt and not u.lower().startswith("www."))
        links.append((u, "", "defanged" if defanged else "text"))
    seen, out = set(), []
    for u, t, w in links:
        u = u.strip()
        if not u or u.startswith(("#", "cid:")) or u.lower().startswith("mailto:") and not t:
            continue
        if u not in seen:
            seen.add(u)
            out.append((u, t, w))
    return out


def run_static(workdir, timeout=240):
    """Run the parse + static scan in a child process with resource limits."""
    def limits():
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (2_500_000_000, 2_500_000_000))
        resource.setrlimit(resource.RLIMIT_CPU, (180, 180))
        resource.setrlimit(resource.RLIMIT_FSIZE, (400_000_000, 400_000_000))
    r = subprocess.run([sys.executable, os.path.abspath(__file__), "_static", workdir], capture_output=True, timeout=timeout,
                       preexec_fn=limits, cwd=os.path.dirname(os.path.abspath(__file__)))
    p = os.path.join(workdir, "static.json")
    if r.returncode != 0 or not os.path.exists(p):
        raise RuntimeError("Could not read this email: " + (r.stderr.decode(errors="replace").strip().splitlines() or ["unknown error"])[-1][:300])
    return json.load(open(p))


# ================================================================ header analysis
FREEMAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "ymail.com",
            "aol.com", "icloud.com", "me.com", "mac.com", "proton.me", "protonmail.com", "gmx.com", "gmx.net", "mail.com",
            "zoho.com", "yandex.com", "yandex.ru", "comcast.net", "att.net", "sbcglobal.net", "verizon.net", "cox.net",
            "charter.net", "earthlink.net", "hotmail.co.uk", "outlook.co.uk", "yahoo.co.uk", "web.de", "qq.com", "163.com"}
NEVER_BLOCK = FREEMAIL | {"microsoft.com", "office.com", "office365.com", "outlook.office365.com", "sharepoint.com",
                          "onmicrosoft.com", "google.com", "docs.google.com", "drive.google.com", "dropbox.com", "docusign.net",
                          "docusign.com", "adobe.com", "amazonaws.com", "apple.com", "linkedin.com", "facebook.com",
                          "salesforce.com", "intuit.com", "paypal.com", "zoom.us", "box.com", "wetransfer.com"}
BRANDS = ("microsoft", "office", "outlook", "onedrive", "sharepoint", "teams", "docusign", "adobe", "paypal", "amazon",
          "apple", "icloud", "google", "netflix", "dhl", "fedex", "ups", "usps", "irs", "wells fargo", "chase", "bank of america",
          "citibank", "intuit", "quickbooks", "zoom", "dropbox", "norton", "mcafee", "geek squad", "coinbase", "voicemail",
          "fax", "payroll", "human resources", "it support", "helpdesk", "help desk", "mail delivery", "mailbox", "admin")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy",
              "t.ly", "tiny.cc", "s.id", "lnkd.in", "goo.gl", "bl.ink", "short.io", "qrco.de", "qr.codes", "linktr.ee"}
ABUSED_HOSTS = ("firebasestorage.googleapis.com", "web.app", "firebaseapp.com", "pages.dev", "workers.dev", "ngrok", "glitch.me",
                "weebly.com", "wixsite.com", "square.site", "godaddysites.com", "blogspot.", "000webhost", "netlify.app",
                "vercel.app", "github.io", "herokuapp.com", "azurewebsites.net", "blob.core.windows.net", "web.core.windows.net",
                "ipfs", "r2.dev", "sites.google.com", "forms.gle", "docs.google.com/forms", "forms.office.com", "jotform",
                "notion.site", "canva.com/design", "dropboxusercontent", "1drv.ms", "sharepoint.com", "my.sharepoint.com",
                "storage.googleapis.com", "s3.amazonaws.com", "translate.goog", "typedream", "webflow.io", "framer.app",
                "replit.app", "onrender.com", "sendgrid.net", "mailchimp", "linkedin.com/redir", "google.com/url",
                "google.com/amp", "bing.com/ck")
TWO_LEVEL = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "com.br", "com.mx", "co.in",
             "co.za", "com.cn", "com.sg", "com.tr", "co.kr", "com.ar", "com.co", "com.hk", "com.tw", "co.il", "com.my", "com.ph"}


def registrable(host):
    host = (host or "").lower().strip(".").split(":")[0]
    if not host or re.fullmatch(r"[\d.]+|\[?[0-9a-f:]+\]?", host):
        return host
    p = host.split(".")
    if len(p) >= 3 and ".".join(p[-2:]) in TWO_LEVEL:
        return ".".join(p[-3:])
    return ".".join(p[-2:])


def addr_parts(v):
    name, addr = email.utils.parseaddr(v or "")
    return name.strip(), addr.strip().lower()


def addr_list(v):
    return [(n.strip(), a.strip().lower()) for n, a in email.utils.getaddresses([v or ""]) if a]


def lev(a, b, cap=3):
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def parse_kv_report(v, sep=";"):
    out = {}
    for part in (v or "").split(sep):
        if ":" in part:
            k, _, val = part.partition(":")
            out[k.strip().upper()] = val.strip()
    return out


def auth_results(hdrs):
    """Parse Authentication-Results headers (top-most first)."""
    res = []
    for k, v in hdrs:
        if k.lower() != "authentication-results":
            continue
        r = {"by": v.split(";", 1)[0].strip()[:80], "raw": " ".join(v.split())[:600]}
        for mech in ("spf", "dkim", "dmarc", "compauth", "arc"):
            m = re.search(rf"\b{mech}=(\w+)", v, re.I)
            if m:
                r[mech] = m.group(1).lower()
        for fld in ("header.from", "smtp.mailfrom", "header.d", "reason", "action"):
            m = re.search(rf"\b{re.escape(fld)}=([^\s;]+)", v, re.I)
            if m:
                r[fld] = m.group(1).strip('"').lower()
        res.append(r)
    return res


def received_hops(hdrs):
    hops = []
    for k, v in hdrs:
        if k.lower() != "received":
            continue
        v1 = " ".join(v.split())
        frm = re.search(r"\bfrom\s+(\S+)(?:\s+\(([^)]*)\))?", v1)
        by = re.search(r"\bby\s+(\S+)", v1)
        ips = [i for i in re.findall(r"[\[(]((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{6,})[\])]", v1)]
        when = v1.rsplit(";", 1)[-1].strip() if ";" in v1 else ""
        hops.append({"from": frm.group(1) if frm else "", "from_detail": (frm.group(2) or "")[:120] if frm else "",
                     "by": by.group(1) if by else "", "ips": ips[:3], "when": when[:60]})
    return hops          # top = last hop (nearest the recipient)


def public_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
        return not (a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast)
    except ValueError:
        return False


def analyze_headers(hdrs, protected_domains):
    H = collections.defaultdict(list)
    for k, v in hdrs:
        H[k.lower()].append(v)
    g = lambda k: (H.get(k) or [""])[0]
    flags = []
    fname, faddr = addr_parts(g("from"))
    fdom = faddr.split("@")[-1] if "@" in faddr else ""
    _, rpath = addr_parts(g("return-path"))
    _, reply = addr_parts(g("reply-to"))
    _, sender_h = addr_parts(g("sender"))
    mid = g("message-id").strip()
    mid_dom = mid.strip("<>").split("@")[-1].lower() if "@" in mid else ""
    auth = auth_results(hdrs)
    a0 = auth[0] if auth else {}
    fr = parse_kv_report(g("x-forefront-antispam-report"))
    xma = parse_kv_report(g("x-microsoft-antispam"))
    scl = g("x-ms-exchange-organization-scl") or fr.get("SCL")
    hops = received_hops(hdrs)
    origin = next((ip for h in reversed(hops) for ip in h["ips"] if public_ip(ip)), None)

    if not fdom:
        flags.append(("Medium", "No usable From address."))
    if a0:
        for mech in ("spf", "dkim", "dmarc"):
            val = a0.get(mech)
            if val in ("fail", "softfail", "permerror", "temperror"):
                flags.append(("High" if mech == "dmarc" or val == "fail" else "Medium", f"{mech.upper()} {val}: the sender's domain did not vouch for this message."))
            elif val == "none":
                flags.append(("Low", f"{mech.upper()} none: the sender's domain publishes no {mech.upper()} record (or no signature)."))
        if a0.get("compauth") == "fail":
            flags.append(("High", f"Microsoft composite authentication failed (reason {a0.get('reason', '?')}): Microsoft judged the From address likely spoofed."))
    if reply and reply.split("@")[-1] != fdom and registrable(reply.split("@")[-1]) != registrable(fdom):
        flags.append(("High" if reply.split("@")[-1] in FREEMAIL else "Medium",
                      f"Replies go to a different domain ({reply}) than the sender ({faddr}): classic for fraud and invoice scams."))
    if rpath and fdom and registrable(rpath.split("@")[-1]) != registrable(fdom):
        flags.append(("Info", f"Envelope sender (Return-Path) is {rpath}: normal for mailing services, suspicious otherwise."))
    if fname:
        emb = re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", fname)
        if emb and emb[0].lower() != faddr:
            flags.append(("High", f'The display name shows a different address ("{fname}") than the real sender ({faddr}).'))
        low = fname.lower()
        hit = next((b for b in BRANDS if re.search(r"(?<![a-z])" + re.escape(b) + r"(?![a-z])", low)), None)
        if hit and fdom and hit.split()[0] not in fdom:
            flags.append(("Medium", f'Display name claims "{fname}" but the mail comes from {fdom}.'))
    if fdom.startswith("xn--") or ".xn--" in fdom or any(ord(ch) > 127 for ch in fdom):
        flags.append(("High", f"Sender domain uses look-alike international characters ({fdom})."))
    for pd in protected_domains:
        if fdom and fdom != pd and not fdom.endswith("." + pd):
            a, b = registrable(fdom).split(".")[0], registrable(pd).split(".")[0]
            if len(b) >= 4 and (lev(a, b) <= 2 or (b in a and a != b)):
                flags.append(("Critical", f"Sender domain {fdom} looks like the recipient's own domain {pd}: impersonation."))
        if fdom == pd or fdom.endswith("." + pd):
            if a0.get("dmarc") in ("fail", "none") or a0.get("compauth") == "fail":
                flags.append(("Critical", "Claims to come from the recipient's own domain, but authentication did not pass: spoofed."))
            else:
                flags.append(("Info", "Comes from the recipient's own domain and passed authentication: if unexpected, the sending account may be compromised."))
    sfv, cat = fr.get("SFV", ""), fr.get("CAT", "")
    if cat:
        catmap = {"PHSH": ("High", "phishing"), "HPHSH": ("Critical", "high-confidence phishing"), "MALW": ("Critical", "malware"),
                  "SPM": ("Medium", "spam"), "HSPM": ("Medium", "high-confidence spam"), "BULK": ("Low", "bulk mail"),
                  "SPOOF": ("High", "spoofing"), "IMP": ("High", "user impersonation"), "DIMP": ("High", "domain impersonation"),
                  "GIMP": ("High", "mailbox-intelligence impersonation"), "UIMP": ("High", "user impersonation"), "AMP": ("Critical", "malware"),
                  "SAP": ("Critical", "Safe Attachments malware"), "OSPM": ("Medium", "outbound spam"), "NONE": None, "INTOS": None}
        hit = catmap.get(cat.upper())
        if hit:
            flags.append((hit[0], f"Microsoft's filter classified it as {hit[1]} (CAT:{cat})" +
                          (", but a rule let it through (SFV:SKN/SKA)." if sfv.upper() in ("SKN", "SKA", "SKI") else ".")))
    if scl and str(scl).strip().lstrip("-").isdigit() and int(scl) >= 5:
        flags.append(("Medium", f"Microsoft spam confidence level {scl} (5 or more = spam)."))
    sophos = [(k, v) for k, v in hdrs if k.lower().startswith("x-sophos")]
    return {"from_name": fname, "from": faddr, "from_domain": fdom, "reply_to": reply, "return_path": rpath, "sender": sender_h,
            "to": addr_list(", ".join(H.get("to", []))), "cc": addr_list(", ".join(H.get("cc", []))),
            "delivered_to": [addr_parts(v)[1] for v in H.get("delivered-to", []) + H.get("x-ms-exchange-organization-originalenvelopeto", [])
                             if addr_parts(v)[1]],
            "subject": g("subject"), "date": g("date"), "message_id": mid, "message_id_domain": mid_dom,
            "auth": auth, "forefront": fr, "bcl": xma.get("BCL"), "scl": scl, "hops": hops, "origin_ip": origin,
            "origin_country": fr.get("CTRY"), "helo": fr.get("H"), "ptr": fr.get("PTR"), "sophos": sophos[:10],
            "x_mailer": g("x-mailer")[:120], "list_unsubscribe": bool(H.get("list-unsubscribe")), "flags": flags}


# ================================================================ links
def unwrap(url):
    """Undo Safe Links, Sophos time-of-click and simple redirectors. Returns (final url, [wrappers])."""
    chain = []
    for _ in range(4):
        try:
            p = urllib.parse.urlsplit(url)
        except ValueError:
            break
        q = urllib.parse.parse_qs(p.query)
        host = (p.hostname or "").lower()
        nxt = None
        if host.endswith("safelinks.protection.outlook.com") and q.get("url"):
            nxt, w = q["url"][0], "Microsoft Safe Links"
        elif "protection.sophos.com" in host and q.get("u"):
            try:
                nxt, w = base64.urlsafe_b64decode(q["u"][0] + "=" * (-len(q["u"][0]) % 4)).decode(), "Sophos time-of-click"
            except Exception:
                nxt = None
        elif host.endswith("urldefense.com") and "__" in url:
            m = re.search(r"/v3/__(.+?)__;", url)
            if m:
                nxt, w = m.group(1), "Proofpoint URL Defense"
        if not nxt:
            for k in ("url", "u", "q", "redirect", "redirect_uri", "target", "dest", "destination", "goto", "link", "r", "to"):
                v = (q.get(k) or [""])[0]
                if re.match(r"(?i)https?://", v):
                    nxt, w = v, f"redirect through {host}"
                    break
        if not nxt or nxt == url:
            break
        chain.append(w)
        url = nxt
    return url, chain


def link_info(url, shown, where):
    u0 = url
    if url.lower().startswith("hxxp"):
        url = "http" + url[4:]
    if url.lower().startswith("www."):
        url = "http://" + url
    final, chain = unwrap(url)
    try:
        p = urllib.parse.urlsplit(final)
        host = (p.hostname or "").lower()
    except ValueError:
        host, p = "", None
    flags = []
    scheme = (p.scheme if p else "").lower()
    if scheme in ("javascript", "data", "vbscript", "file"):
        flags.append(("Critical", f"{scheme}: link runs code or opens local content."))
    if re.fullmatch(r"[\d.]+", host) or host.startswith("["):
        flags.append(("High", "Link goes to a bare IP address."))
    if host.startswith("xn--") or ".xn--" in host:
        flags.append(("High", "Look-alike international characters in the link's domain."))
    if registrable(host) in SHORTENERS or host in SHORTENERS:
        flags.append(("Medium", "Link shortener hides the real destination."))
    hit = next((h for h in ABUSED_HOSTS if h in final.lower()), None)
    if hit:
        flags.append(("Low", f"Hosted on a free/shared service often abused for phishing pages ({hit})."))
    if "@" in (p.netloc if p else "") and "mailto" not in scheme:
        flags.append(("High", "Link uses user@host trickery to disguise its destination."))
    st = (shown or "").strip().lower()
    m = re.search(r"([a-z0-9-]+(?:\.[a-z0-9-]+)+)", st) if re.search(r"https?://|www\.|\.[a-z]{2,}(/|$)", st) else None
    if m and host and registrable(m.group(1)) != registrable(host) and registrable(m.group(1)) not in ("", host):
        flags.append(("High", f'Shows "{shown[:80]}" but actually goes to {host}.'))
    if re.search(r"(?i)\.(exe|scr|js|vbs|hta|iso|img|zip|rar|7z|lnk|msi|one|html?)(\?|$)", p.path if p else ""):
        flags.append(("Medium", "Link points straight at a downloadable file."))
    if re.search(r"(?i)#[A-Za-z0-9+/=_-]*@|[?&#](e|email|mail|user|login_hint)=[^&]*(@|%40)", final):
        flags.append(("High", "Link carries the recipient's email address (pre-filled fake sign-in page pattern)."))
    if where == "defanged":
        # written as hxxp / [.] so it cannot be clicked: quoted as evidence (abuse reports, security notices), not a lure
        flags = [("Info", "Quoted, defanged link (not clickable); checked as evidence only.")] + [("Info", t) for _, t in flags]
    return {"url": u0[:1500], "final": final[:1500], "wrapped_by": chain, "host": host, "domain": registrable(host),
            "shown": (shown or "")[:200], "where": where, "flags": flags}


# ================================================================ scanners and lookups
def clamd_scan(data):
    if not os.path.exists(CLAMD):
        return {"status": "unavailable", "detail": "ClamAV is not running on the VM."}
    try:
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(120)
        s.connect(CLAMD)
        s.sendall(b"zINSTREAM\0")
        for i in range(0, len(data), 65536):
            chunk = data[i:i + 65536]
            s.sendall(struct.pack("!L", len(chunk)) + chunk)
        s.sendall(struct.pack("!L", 0))
        resp = b""
        while not resp.endswith(b"\0"):
            b = s.recv(4096)
            if not b:
                break
            resp += b
        s.close()
        r = resp.decode(errors="replace").strip("\0").strip()
        if r.endswith("FOUND"):
            return {"status": "infected", "detail": r.split(":", 1)[-1].replace("FOUND", "").strip()}
        if r.endswith("OK"):
            return {"status": "clean", "detail": "No known malware signature."}
        return {"status": "error", "detail": r[:200]}
    except Exception as ex:
        return {"status": "error", "detail": str(ex)[:200]}


def clamd_version():
    """None when clamd is not answering; otherwise the engine/signature version (clamd's own VERSION command is disabled)."""
    try:
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(5)
        s.connect(CLAMD)
        s.sendall(b"zPING\0")
        ok = s.recv(20).startswith(b"PONG")
        s.close()
    except Exception:
        return None
    if not ok:
        return None
    try:
        r = subprocess.run(["clamscan", "--version"], capture_output=True, timeout=10)
        v = r.stdout.decode(errors="replace").strip()
        return "ClamAV " + v.split(" ", 1)[1].replace("/", ", signatures ", 1).replace("/", " of ", 1) if v.startswith("ClamAV ") else "ClamAV running"
    except Exception:
        return "ClamAV running"


def http_json(url, headers=None, data=None, timeout=25):
    req = urllib.request.Request(url, headers={"User-Agent": "m365tool-emailcheck", "Accept": "application/json", **(headers or {})},
                                 data=json.dumps(data).encode() if data is not None else None,
                                 method="POST" if data is not None else "GET")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except ValueError:
            return e.code, {}


class VTQuota(RuntimeError):
    pass


class VT:
    """VirusTotal v3, lookups only (GET). Free keys allow 4 requests a minute and 500 a day."""

    _lock = threading.Lock()
    _sent = collections.deque()      # times of recent requests, shared by every check (the limit is per key, per minute)

    def __init__(self, key, per_min=4):
        self.key, self.per_min, self.used = key, max(1, per_min), 0

    def get(self, path):
        with VT._lock:               # up to per_min at once, then wait for the oldest to leave the 60 s window
            while True:
                now = time.time()
                while VT._sent and now - VT._sent[0] >= 60.5:
                    VT._sent.popleft()
                if len(VT._sent) < self.per_min:
                    break
                time.sleep(60.5 - (now - VT._sent[0]))
            VT._sent.append(time.time())
            self.used += 1
        code, j = http_json("https://www.virustotal.com/api/v3/" + path, {"x-apikey": self.key})
        if code == 404:
            return None
        if code == 429:
            raise VTQuota("VirusTotal quota reached (free key: 4 a minute, 500 a day)")
        if code != 200:
            raise RuntimeError(f"VirusTotal HTTP {code}: {(j.get('error') or {}).get('message', '')[:120]}")
        return j.get("data", {}).get("attributes", {})

    @staticmethod
    def summary(attr, kind, ident):
        if attr is None:
            return {"known": False, "text": f"Not known to VirusTotal (never seen; nothing was uploaded)."}
        st = attr.get("last_analysis_stats") or {}
        mal, sus = st.get("malicious", 0), st.get("suspicious", 0)
        tot = sum(v for v in st.values() if isinstance(v, int))
        label = ((attr.get("popular_threat_classification") or {}).get("suggested_threat_label") or "")
        link = {"file": f"https://www.virustotal.com/gui/file/{ident}", "url": f"https://www.virustotal.com/gui/url/{ident}",
                "domain": f"https://www.virustotal.com/gui/domain/{ident}"}[kind]
        out = {"known": True, "malicious": mal, "suspicious": sus, "engines": tot, "label": label, "link": link,
               "reputation": attr.get("reputation"), "text": f"{mal} of {tot} engines flag it as malicious" + (f", {sus} suspicious" if sus else "") +
               (f" ({label})" if label else "")}
        if kind == "domain" and attr.get("creation_date"):
            out["created"] = dt.datetime.fromtimestamp(attr["creation_date"], dt.timezone.utc).date().isoformat()
        return out


def gsb_lookup(key, urls):
    if not urls:
        return {}
    body = {"client": {"clientId": "m365tool", "clientVersion": "1"},
            "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                           "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                           "threatEntries": [{"url": u} for u in urls[:500]]}}
    code, j = http_json(f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={urllib.parse.quote(key)}", data=body)
    if code != 200:
        raise RuntimeError(f"Safe Browsing HTTP {code}: {(j.get('error') or {}).get('message', '')[:120]}")
    out = {}
    for m in j.get("matches") or []:
        out.setdefault(m["threat"]["url"], []).append(m["threatType"].replace("_", " ").lower())
    return out


def urlscan_search(key, domain):
    hdr = {"API-Key": key} if key else {}
    q = urllib.parse.quote(f"domain:{domain}")
    code, j = http_json(f"https://urlscan.io/api/v1/search/?q={q}&size=10", hdr)
    if code != 200:
        raise RuntimeError(f"urlscan.io HTTP {code}")
    res = j.get("results") or []
    mal = [r for r in res if ((r.get("verdicts") or {}).get("overall") or {}).get("malicious")]
    newest = res[0] if res else None
    return {"scans": j.get("total", len(res)), "malicious": len(mal),
            "newest": (newest.get("task") or {}).get("time", "")[:10] if newest else None,
            "link": f"https://urlscan.io/search/#{urllib.parse.quote('domain:' + domain)}",
            "text": (f"{j.get('total', len(res))} public scan(s)" + (f", {len(mal)} marked malicious" if mal else "")) if res else "Never scanned publicly."}


def dig(name, typ):
    try:
        r = subprocess.run(["dig", "+short", "+time=3", "+tries=1", typ, name], capture_output=True, timeout=10)
        return [l.strip().strip('"').replace('" "', "") for l in r.stdout.decode(errors="replace").splitlines() if l.strip()]
    except Exception:
        return []


def domain_age(domain):
    code, j = http_json(f"https://rdap.org/domain/{urllib.parse.quote(domain)}", timeout=20)
    if code != 200:
        return None
    for ev in j.get("events") or []:
        if ev.get("eventAction") == "registration" and ev.get("eventDate"):
            d = ev["eventDate"][:10]
            try:
                days = (utcnow().date() - dt.date.fromisoformat(d)).days
            except ValueError:
                days = None
            regs = [e2 for e2 in j.get("entities") or [] if "registrar" in (e2.get("roles") or [])]
            name = None
            if regs:
                for item in (regs[0].get("vcardArray") or [None, []])[1]:
                    if item and item[0] == "fn":
                        name = item[3]
            return {"registered": d, "days": days, "registrar": name}
    return None


def dns_profile(domain):
    spf = [t for t in dig(domain, "TXT") if t.lower().startswith("v=spf1")]
    dmarc = [t for t in dig("_dmarc." + domain, "TXT") if t.lower().startswith("v=dmarc1")]
    mx = dig(domain, "MX")
    pol = re.search(r"(?i)\bp=(\w+)", dmarc[0]).group(1).lower() if dmarc and re.search(r"(?i)\bp=(\w+)", dmarc[0]) else None
    return {"spf": spf[0][:300] if spf else None, "dmarc": dmarc[0][:300] if dmarc else None, "dmarc_policy": pol,
            "mx": [m[:120] for m in mx[:5]]}


# ================================================================ pseudonymization of the recipient side
class Protect:
    """Hides the recipient side (customer's people, addresses, domains, private IPs). Sender details stay visible."""

    def __init__(self, domains, people):
        self.domains = sorted({d.lower() for d in domains if d}, key=len, reverse=True)
        self.map, self.n = {}, collections.Counter()
        for d in self.domains:
            self._ph("domain", d)
        self.addrs, self.names = {}, {}
        for name, addr in people:
            if addr:
                self._addr(addr.lower())
            if name and len(name) >= 3 and "@" not in name:
                self.names[name] = self._ph("person", name.lower()).replace("person-", "Recipient ")
                for part in name.replace(",", " ").split():
                    if len(part) >= 3 and part.lower() not in ("the", "and", "inc", "llc", "ltd", "company", "group", "office", "admin", "info", "sales"):
                        self.names.setdefault(part, self.names[name] + " (name)")

    def _ph(self, kind, v):
        k = (kind, v)
        if k not in self.map:
            self.n[kind] += 1
            self.map[k] = f"{kind}-{self.n[kind]}"
        return self.map[k]

    def _dom_ph(self, d):
        for pd in self.domains:
            if d == pd or d.endswith("." + pd):
                return d[: -len(pd)] + self._ph("domain", pd)
        return None

    def _addr(self, a):
        if a in self.addrs:
            return self.addrs[a]
        local, _, d = a.partition("@")
        dp = self._dom_ph(d) or d
        ph = f'{self._ph("user", a)}@{dp}'
        self.addrs[a] = ph
        return ph

    def text(self, s):
        if not isinstance(s, str) or not s:
            return s

        def em(m):
            a = m.group(0).lower()
            d = a.split("@")[-1]
            if a in self.addrs or self._dom_ph(d):
                return self._addr(a)
            return m.group(0)
        def em_enc(m):          # addresses URL-encoded inside links: name%40domain
            a = f"{urllib.parse.unquote(m.group(1))}@{m.group(2)}".lower()
            if a in self.addrs or self._dom_ph(m.group(2).lower()):
                return urllib.parse.quote(self._addr(a), safe="")
            return m.group(0)
        s = re.sub(r"([A-Za-z0-9._+'-]+)(?:%40|%2540)([A-Za-z0-9.-]+\.[A-Za-z]{2,})", em_enc, s)
        s = re.sub(r"[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", em, s)
        for name, ph in sorted(self.names.items(), key=lambda x: -len(x[0])):
            s = re.sub(r"(?<!\w)" + re.escape(name) + r"(?!\w)", ph, s, flags=re.I)
        for d in self.domains:
            s = re.sub(r"(?<![A-Za-z-])" + re.escape(d) + r"(?![\w-])", self._ph("domain", d), s, flags=re.I)
            # the same domain with dashes, as in hosting names like name-example-com-s-account.workers.dev
            s = re.sub(r"(?<![A-Za-z0-9])" + re.escape(d.replace(".", "-")) + r"(?![A-Za-z0-9])", self._ph("domain", d).replace(".", "-"), s, flags=re.I)
            label = d.split(".")[0]
            if len(label) >= 5 and d.endswith(".onmicrosoft.com") is False:
                s = re.sub(r"(?<![A-Za-z0-9])" + re.escape(label) + r"(?![A-Za-z0-9])", self._ph("domain", d).replace("domain", "org"), s, flags=re.I)

        def ip(m):
            v = m.group(0)
            try:
                a = ipaddress.ip_address(v)
                return self._ph("private-ip", v) if a.is_private else v
            except ValueError:
                return v
        return re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", ip, s)

    def obj(self, o):
        if isinstance(o, dict):
            return {k: self.obj(v) for k, v in o.items()}
        if isinstance(o, (list, tuple)):
            return [self.obj(v) for v in o]
        return self.text(o)

    def reverse_map(self):
        out = {v: k[1] for k, v in self.map.items()}
        for a, ph in self.addrs.items():
            out[ph] = a
        for name, ph in self.names.items():
            out[ph] = name
        for d in self.domains:
            out[self._ph("domain", d).replace("domain", "org")] = d.split(".")[0]
        return out


# ================================================================ AI verdict
VERDICTS = ["Phishing", "Malware", "Fraud / business email compromise", "Scam", "Spam", "Marketing or bulk (legitimate sender)",
            "Legitimate", "Suspicious, unclear"]
AI_SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": VERDICTS},
        "confidence": {"type": "string", "enum": ["High", "Medium", "Low"]},
        "risk": {"type": "string", "enum": ["Critical", "High", "Medium", "Low", "None"]},
        "headline": {"type": "string", "description": "One plain sentence: what this email is."},
        "summary": {"type": "string", "description": "4-8 sentences for the MSP technician: what it is, how you know, what it tries to make the reader do."},
        "evidence": {"type": "array", "items": {"type": "object", "properties": {
            "point": {"type": "string"}, "direction": {"type": "string", "enum": ["Malicious", "Legitimate", "Neutral"]}},
            "required": ["point", "direction"], "additionalProperties": False}},
        "lure": {"type": "string", "description": "The trick or ask (fake invoice, password expiry, voicemail, payment change...); 'none' if legitimate."},
        "user_actions": {"type": "array", "items": {"type": "string"}, "description": "What the person who received it should do."},
        "if_interacted": {"type": "array", "items": {"type": "string"},
                          "description": "Steps if they clicked, opened the attachment, entered a password, replied or paid. Empty if harmless."},
        "admin_actions": {"type": "array", "items": {"type": "object", "properties": {"step": {"type": "string"}, "where": {"type": "string"}},
                                                     "required": ["step", "where"], "additionalProperties": False}},
        "block": {"type": "array", "description": "Entries worth blocking tenant-wide. Empty unless malicious with Medium+ confidence.",
                  "items": {"type": "object", "properties": {
                      "type": {"type": "string", "enum": ["Sender address", "Sender domain", "URL", "File hash"]},
                      "value": {"type": "string"}, "reason": {"type": "string"}},
                      "required": ["type", "value", "reason"], "additionalProperties": False}},
        "report_to_authorities": {"type": "boolean", "description": "True only for phishing, malware, fraud or scam with Medium+ confidence."},
        "customer_email": {"type": "object", "properties": {"subject": {"type": "string"}, "body": {"type": "string"}},
                           "required": ["subject", "body"], "additionalProperties": False},
    },
    "required": ["verdict", "confidence", "risk", "headline", "summary", "evidence", "lure", "user_actions", "if_interacted",
                 "admin_actions", "block", "report_to_authorities", "customer_email"],
    "additionalProperties": False,
}

AI_SYSTEM = """You are the email threat analyst inside an MSP's Microsoft 365 security tool. A customer forwarded a \
suspicious email to their MSP technician, and the tool has already parsed it, scanned the attachments (ClamAV, VirusTotal \
hash lookups, macro/script/PDF analysis), checked authentication headers, unwrapped and looked up the links (VirusTotal, \
Google Safe Browsing, urlscan.io), and checked the sender's DNS and domain age. You get those facts plus the headers and \
text. Nothing was ever opened or clicked.

The recipient side is pseudonymized: addresses like user-1@domain-1, names like "Recipient 1", "org-1" for the customer's \
company name, private-ip-N. Use these placeholders exactly as written so the tool can put the real values back. The \
sender, links, sending servers and public IPs are real.

How to judge:
- Weigh everything together. Passing SPF/DKIM/DMARC only proves the domain sent it: phishers own domains, and real \
accounts get compromised. A failure on a big brand's domain, a reply-to that leads elsewhere, a brand-new domain, a \
mismatched link, a credential form, an HTML or password-protected attachment, or a scanner hit are strong signs.
- Marketing and newsletters from real companies are not phishing, even when pushy. Unwanted bulk mail is "Spam" only if \
the sender is disreputable or the recipient never signed up; otherwise "Marketing or bulk (legitimate sender)".
- A legitimate service (SharePoint, DocuSign, Dropbox, Google Docs) can be the delivery vehicle: judge who shared it and why.
- If the facts are too thin (for example only text, no headers), say so and choose "Suspicious, unclear" with Low confidence \
rather than guessing; tell the technician what would settle it.
- Microsoft or Sophos verdicts in the headers are evidence, not the final word.

Blocking: recommend blocks only for malicious mail with Medium or High confidence. Block a sender domain only when the \
whole domain exists for abuse (look-alike, newly registered, throwaway). For free mail providers or a real company whose \
account was likely compromised, block the address only and say the real company should be warned. Never block the \
recipient's own domain or major platforms. Add URLs (domain/* form) and file SHA-256 hashes when they are malicious.

The customer email goes from the technician to the person who forwarded the email (the reporter). Write it in plain, \
friendly, non-technical English, short (about 120-220 words): the verdict in the first sentence, two or three reasons \
they can see for themselves, exactly what to do now (for phishing: do not click, do not reply, delete it; if they already \
clicked or entered a password, contact us right away), and a thank-you for checking. Greet them by the placeholder name \
if one is given for the reporter, otherwise "Hi,". Do not add a signature or sign-off name; the tool appends one. Do \
not include live links from the suspicious email. If it is legitimate, say so clearly and that they can use it normally. \
The subject should be like "Re: <their subject>: safe" or "Re: <their subject>: phishing, please delete"."""


def ai_conf():
    import analyst
    return analyst.conf()


def call_ai(text):
    import analyst
    c = analyst.conf()
    if c.get("AI_ENABLED") != "1":
        raise RuntimeError("AI is turned off (AI_ENABLED in config/ai.env)")
    client = analyst.get_client(c)
    model = c.get("AI_MODEL") or "claude-opus-5-5"
    req = dict(model=model, max_tokens=16000, system=AI_SYSTEM, messages=[{"role": "user", "content": text}],
               output_config={"effort": c.get("EMAILCHECK_EFFORT") or "medium", "format": {"type": "json_schema", "schema": AI_SCHEMA}})
    if model in ("claude-opus-5-5", "claude-sonnet-5-5", "claude-opus-5", "claude-fable-5-2", "claude-fable-5-1"):
        resp = client.beta.messages.create(betas=["server-side-fallback-2026-07-01"], fallbacks="default", **req)
    else:
        resp = client.messages.create(**req)
    if resp.stop_reason == "refusal":
        raise RuntimeError(f"the model declined ({getattr(getattr(resp, 'stop_details', None), 'category', None)})")
    if resp.stop_reason == "max_tokens":
        raise RuntimeError("the answer was cut off")
    out = json.loads(next(b.text for b in resp.content if b.type == "text"))
    u = resp.usage
    pin, pout = analyst.PRICE.get(model, (4.0, 20.0))
    return out, round((u.input_tokens * pin + u.output_tokens * pout) / 1_000_000, 4), getattr(resp, "model", model)


def compose_ai(r, protect):
    h = r["headers_analysis"]
    keep_hdr = ("from", "to", "cc", "reply-to", "return-path", "sender", "subject", "date", "message-id", "authentication-results",
                "received-spf", "dkim-signature", "x-forefront-antispam-report", "x-microsoft-antispam", "x-ms-exchange-organization-scl",
                "x-mailer", "list-unsubscribe", "x-originating-ip", "arc-authentication-results")
    hdrs = [(k, v[:1500]) for k, v in r["raw_headers"] if k.lower() in keep_hdr or k.lower().startswith("x-sophos")][:60]
    received = [(k, v[:400]) for k, v in r["raw_headers"] if k.lower() == "received"][:12]
    body = r.get("text") or ""
    pack = {
        "how_received": ("The customer forwarded it as an attachment; this is the attached original." if r.get("wrapper") and not r["wrapper"].get("error")
                         else "Pasted text from Outlook." if r["source"] == "paste" else f"Uploaded as .{r['source']} file."),
        "reporter": r.get("reply_to") or "(unknown)",
        "reporter_note": (r.get("wrapper") or {}).get("text", "")[:1500],
        "limits": r.get("limits", []),
        "header_findings": [f"[{s}] {t}" for s, t in h["flags"]],
        "authentication": h["auth"][:3],
        "microsoft_filter": {"SCL": h.get("scl"), "BCL": h.get("bcl"), "SFV": h["forefront"].get("SFV"), "CAT": h["forefront"].get("CAT"),
                             "country": h.get("origin_country"), "helo": h.get("helo"), "ptr": h.get("ptr")},
        "origin_ip": h.get("origin_ip"),
        "sender_domain": r.get("sender_domain_info"),
        "links": [{k: l.get(k) for k in ("shown", "url", "final", "wrapped_by", "domain", "flags", "vt", "gsb", "urlscan", "domain_age", "where")}
                  for l in r["links"][:30]],
        "attachments": [{k: a.get(k) for k in ("name", "declared", "mime", "type", "size", "sha256", "flags", "notes", "macros", "clamav", "vt",
                                               "archive", "urls")} | {"text_excerpt": (a.get("text") or "")[:1500]}
                        for a in r["attachments"]],
        "whole_file_clamav": r.get("clamav_whole"),
        "html_notes": r.get("html_notes"),
        "headers": hdrs, "received_chain_top_first": received,
        "body_text": body[:12000] + ("\n[... cut ...]" if len(body) > 12000 else ""),
    }
    pack = protect.obj(pack)
    return ("Analyze this email. Facts collected by the tool:\n\n" + json.dumps(pack, indent=1, ensure_ascii=False, default=str))


# ================================================================ the pipeline
def conf():
    import settings as ST
    return ST.load()


def _strings(o):
    if isinstance(o, str):
        yield o
    elif isinstance(o, dict):
        for v in o.values():
            yield from _strings(v)
    elif isinstance(o, (list, tuple)):
        for v in o:
            yield from _strings(v)


def ai_refusal(content, addresses):
    """Why this email must not go to the AI, or None. A connected customer with AI analysis off (or disconnected, or not
    started) is recognized by any of its domains or its name anywhere in the email. An email with no address to tell
    whose it is counts as theirs too, as long as there is such a customer."""
    from m365lib import ai_allowed, customer_tenants
    off = {}
    for d, tid in tenants_by_domain().items():
        if not ai_allowed(tid):
            off.setdefault(tid, set()).add(d)
    custs = customer_tenants()
    for tid, t in custs.items():
        if not ai_allowed(tid):
            off.setdefault(tid, set()).update(x.lower() for x in (t.get("domains") or []) + [t.get("domain") or "", t.get("name") or ""])
    if not off:
        return None
    text = urllib.parse.unquote("\n".join(_strings(content))).lower()
    for tid, words in off.items():
        if any(len(w) >= 4 and re.search(r"(?<![a-z0-9-])" + re.escape(w) + r"(?![a-z0-9-])", text) for w in words):
            return (f"this email involves {custs.get(tid, {}).get('name') or min(words, key=len)}, and AI analysis is off for them "
                    "(Settings > Tenants)")
    if not any("@" in (a or "") for a in addresses):
        return ("the email does not show whose it is, and AI analysis is off for at least one customer. Check it again with the "
                "customer's address under Reply to")
    return None


def new_check(raw, filename, reply_to="", mode="auto"):
    conn = db()
    prepare(conn)
    cur = conn.execute("INSERT INTO email_checks (created, status, stage, filename, size, sha256, mode, reply_to) VALUES (?,?,?,?,?,?,?,?)",
                       (iso(utcnow()), "running", "Saving", (filename or "pasted text")[:200], len(raw), hashlib.sha256(raw).hexdigest(),
                        mode, (reply_to or "")[:200]))
    cid = cur.lastrowid
    conn.commit()
    d = os.path.join(STORE, str(cid))
    os.makedirs(d, mode=0o700, exist_ok=True)
    fd = os.open(os.path.join(d, "original"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)
    return cid


def stage(cid, text):
    conn = db()
    conn.execute("UPDATE email_checks SET stage=? WHERE id=?", (text, cid))
    conn.commit()


def tenants_by_domain():
    conn = db(readonly=True)
    import mailtrace as MT
    out = {}
    for (tid,) in conn.execute("SELECT tenant_id FROM tenants"):
        for d in MT.org_domains(conn, tid):
            out[d] = tid
    return out


def run(cid, reply_to=None, mode=None):
    """Run (or re-run) a check. Safe to call from a background thread."""
    conn = db()
    prepare(conn)
    row = conn.execute("SELECT filename, reply_to, mode FROM email_checks WHERE id=?", (cid,)).fetchone()
    filename, rt0, mode0 = row
    reply_to = reply_to if reply_to is not None else rt0
    mode = mode or mode0 or "auto"
    conn.execute("UPDATE email_checks SET status='running', stage=?, mode=?, reply_to=?, error=NULL WHERE id=?",
                 ("Reading the email", mode, reply_to, cid))
    conn.commit()
    try:
        r = _run(cid, filename, reply_to, mode)
        conn = db()
        conn.execute("UPDATE email_checks SET status='done', stage='Done', subject=?, sender=?, reporter=?, reply_to=?, tenant_id=?, "
                     "verdict=?, confidence=?, risk=?, result=?, ai_sent=?, ai_mapping=?, ai_cost=? WHERE id=?",
                     (r["headers_analysis"]["subject"][:300], r["headers_analysis"]["from"][:200], r.get("reporter"), r.get("reply_to"),
                      r.get("tenant_id"), (r.get("ai") or {}).get("verdict") or r["prelim"]["verdict"],
                      (r.get("ai") or {}).get("confidence") or r["prelim"]["confidence"],
                      (r.get("ai") or {}).get("risk") or r["prelim"]["risk"], json.dumps(r, default=str),
                      r.pop("_ai_sent", None), r.pop("_ai_mapping", None), r.get("ai_cost"), cid))
        conn.commit()
    except Exception as ex:
        log.exception("email check %s failed", cid)
        conn = db()
        conn.execute("UPDATE email_checks SET status='error', stage='Failed', error=? WHERE id=?", (str(ex)[:600], cid))
        conn.commit()
    return cid


def _run(cid, filename, reply_to, mode):
    c = conf()
    d = os.path.join(STORE, str(cid))
    json.dump({"filename": filename, "mode": mode}, open(os.path.join(d, "meta.json"), "w"))
    shutil.rmtree(os.path.join(d, "att"), ignore_errors=True)
    stage(cid, "Reading the email and scanning attachments (isolated)")
    st = run_static(d)
    r = {"id": cid, "source": st["source"], "raw_headers": [tuple(x) for x in st["headers"]], "text": st["text"],
         "wrapper": st.get("wrapper"), "mode": mode, "attached_email_count": st.get("attached_email_count", 0), "limits": [],
         "lookups": {}, "errors": []}
    if st.get("no_headers"):
        r["limits"].append("No email headers were included, so the sender's servers and authentication could not be checked. "
                           "In Outlook: open the message > File > Properties > Internet headers, and paste those too.")
    if st.get("no_transport_headers"):
        r["limits"].append("This .msg file has no internet headers (it was never sent through a mail server, or Outlook dropped them).")
    # who reported it, and whose identities to protect
    wrapper_from = None
    if r["wrapper"] and r["wrapper"].get("headers"):
        wh = dict((k.lower(), v) for k, v in r["wrapper"]["headers"])
        wrapper_from = addr_parts(wh.get("from", ""))
        r["reporter"] = wrapper_from[1]
        r["reporter_name"] = wrapper_from[0]
        r["wrapper_subject"] = wh.get("subject", "")
        r["wrapper_message_id"] = wh.get("message-id", "").strip()
    r["reply_to"] = reply_to or r.get("reporter") or ""
    tbd = tenants_by_domain()
    hdr_tmp = dict((k.lower(), v) for k, v in r["raw_headers"])
    rcpt = addr_list(", ".join(v for k, v in r["raw_headers"] if k.lower() in ("to", "cc", "delivered-to")))
    rcpt_domains = {a.split("@")[-1] for _, a in rcpt if "@" in a}
    if r["reply_to"] and "@" in r["reply_to"]:
        rcpt_domains.add(r["reply_to"].split("@")[-1].lower())
    tid = next((tbd[x] for x in rcpt_domains if x in tbd), None)
    r["tenant_id"] = tid
    protected = set(rcpt_domains)
    if tid:
        import mailtrace as MT
        protected |= MT.org_domains(db(readonly=True), tid)
    protected = {p for p in protected if p not in FREEMAIL}
    people = list(rcpt) + ([wrapper_from] if wrapper_from else []) + ([("", r["reply_to"])] if r["reply_to"] else [])
    if r["wrapper"] and r["wrapper"].get("headers"):            # the forward's own To/Cc: the technician
        people += addr_list(", ".join(v for k, v in r["wrapper"]["headers"] if k.lower() in ("to", "cc")))
    try:                                                        # the technician's own mailbox
        import mailsend
        me = mailsend.status().get("account")
        if me:
            people.append(("", me.lower()))
    except Exception:
        pass
    protected |= {a.split("@")[-1] for _, a in people if "@" in a and a.split("@")[-1] not in FREEMAIL}
    if tid:                                                     # everyone in the customer's tenant, and its name
        try:
            import findings as F
            if F._conn is None:
                rconn = db(readonly=True)
                F.use(lambda: rconn)
            for u in F.posture(tid)["users"]:
                for addr in (u.get("mail"), u.get("userPrincipalName")):
                    if addr:
                        people.append((u.get("displayName") or "", addr.lower()))
            tdoms = MT.org_domains(db(readonly=True), tid)
            for (addr,) in db(readonly=True).execute("SELECT DISTINCT lower(recipient) FROM mail_trace WHERE tenant_id=? LIMIT 5000", (tid,)):
                if addr and addr.split("@")[-1] in tdoms:          # aliases and shared mailboxes too
                    people.append(("", addr))
            org = (F.snap(tid, "organization")[0] or [{}])[0]
            if org.get("displayName"):
                people.append((org["displayName"], ""))
        except Exception as ex:
            log.warning("tenant people for redaction: %s", ex)
    for _, a in list(people):                                   # mailbox names used as words ("Hi rick")
        local = a.split("@")[0] if "@" in a else ""
        if len(local) >= 4 and re.fullmatch(r"[a-z][a-z0-9]*", local) and local not in ("info", "admin", "sales", "support", "office", "billing", "accounts", "noreply"):
            people.append((local, ""))
    stage(cid, "Checking the headers")
    h = analyze_headers(r["raw_headers"], protected)
    r["headers_analysis"] = h
    # body + links
    html_notes = None
    if st["html"]:
        hs = html_scan(st["html"])
        if not r["text"].strip():
            r["text"] = hs["text"]
        html_notes = {"forms": hs["forms"][:5], "scripts": hs["scripts"], "iframes": hs["iframes"], "remote_images": hs["remote_images"],
                      "meta_refresh": hs["meta_refresh"][:3]}
        if hs["forms"]:
            h["flags"].append(("Critical", "The email itself contains a form that submits data somewhere: emails asking you to type into them are almost always phishing."))
        if hs["scripts"]:
            h["flags"].append(("High", "The email contains script code (Outlook blocks it, but legitimate senders do not include it)."))
    r["html_notes"] = html_notes
    links = [link_info(u, t, w) for u, t, w in extract_links({"html": st["html"], "text": st["text"]})][:60]
    for a in st["attachments"]:
        for u in a.get("urls") or []:
            if not any(l["url"] == u for l in links):
                links.append(link_info(u, "", f"inside {a['name']}"))
    r["links"] = links[:80]
    if not links and not st["attachments"] and len(r["text"]) < 600:
        r["limits"].append("Short text with no links or attachments: check the original for an image with a QR code or a phone number to call.")
    # ClamAV
    stage(cid, "Virus scan (ClamAV)")
    for a in st["attachments"]:
        try:
            data = open(a["file"], "rb").read()
        except OSError:
            data = b""
        a["clamav"] = clamd_scan(data) if data else {"status": "skipped", "detail": "empty"}
        if a["clamav"]["status"] == "infected":
            a["flags"].insert(0, ("Critical", f"ClamAV: {a['clamav']['detail']}"))
        for ch in a.get("children") or []:
            if ch.get("flags"):
                a["flags"] += [(s, f"{ch['name']}: {t}") for s, t in ch["flags"]]
        a.pop("file", None)
    r["clamav_whole"] = clamd_scan(open(os.path.join(d, "original"), "rb").read())
    r["clamav_version"] = clamd_version()
    shutil.rmtree(os.path.join(d, "att"), ignore_errors=True)       # scanned: do not keep loose attachments
    r["attachments"] = st["attachments"]
    # outside lookups
    stage(cid, "Looking up the sender, links and files")
    lookups(r, c)
    # mail trace correlation (the message may have gone through a monitored tenant)
    mid = h.get("message_id")
    if mid and tid:
        try:
            row = db(readonly=True).execute("SELECT COUNT(*), COUNT(DISTINCT recipient) FROM mail_trace WHERE tenant_id=? AND message_id=?",
                                            (tid, mid)).fetchone()
            if row and row[0]:
                r["trace"] = {"tenant_id": tid, "rows": row[0], "recipients": row[1], "message_id": mid}
        except Exception:
            pass
    r["prelim"] = prelim_verdict(r)
    # AI
    stage(cid, "AI analysis")
    protect = Protect(protected, people)
    r["ai_off"] = ai_refusal([st, r["reply_to"], filename or ""],
                             [a for _, a in rcpt] + ([wrapper_from[1]] if wrapper_from else []) + [r["reply_to"]])
    if r["ai_off"]:
        r["customer_email"] = customer_email(r, c)
        return r
    try:
        text = compose_ai(r, protect)
        r["_ai_sent"] = text
        mapping = protect.reverse_map()
        r["_ai_mapping"] = json.dumps(mapping)
        out, cost, model = call_ai(text)
        import analyst
        out = analyst.unredact(out, mapping)
        r["ai"], r["ai_cost"], r["ai_model"] = out, cost, model
        r["ai"]["block"] = sanitize_blocks(out.get("block") or [], protected)
    except Exception as ex:
        r["ai_error"] = str(ex)[:300]
        r["errors"].append(f"AI analysis: {ex}"[:300])
    r["customer_email"] = customer_email(r, c)
    return r


def lookups(r, c):
    L = r["lookups"]
    vt = VT(c["VT_API_KEY"], int(c.get("VT_PER_MIN") or 4)) if c.get("VT_API_KEY") else None
    gkey, ukey = c.get("GSB_API_KEY"), c.get("URLSCAN_API_KEY")
    L["services"] = {"virustotal": bool(vt), "safe_browsing": bool(gkey), "urlscan": True, "dns": True, "rdap": True}
    h = r["headers_analysis"]
    sd = registrable(h.get("from_domain") or "")
    info = {}
    if sd and sd not in FREEMAIL:
        info = {"domain": sd, **dns_profile(h["from_domain"])}
        try:
            info["age"] = domain_age(sd)
        except Exception as ex:
            r["errors"].append(f"domain age: {ex}"[:200])
        if info.get("age") and info["age"].get("days") is not None and info["age"]["days"] < 90:
            h["flags"].append(("High", f"Sender domain {sd} was registered only {info['age']['days']} days ago ({info['age']['registered']})."))
        if not info.get("mx"):
            h["flags"].append(("Medium", f"Sender domain {sd} cannot receive mail (no MX record): replies go nowhere, typical of throwaway domains."))
    elif sd:
        info = {"domain": sd, "freemail": True}
    r["sender_domain_info"] = info
    # unique link domains
    doms = []
    for l in r["links"]:
        if l["domain"] and l["domain"] not in doms and not re.fullmatch(r"[\d.]+", l["domain"]):
            doms.append(l["domain"])
    def age_of(dm):
        try:
            return dm, domain_age(dm)
        except Exception:
            return dm, None
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        ages = {dm: a for dm, a in pool.map(age_of, [d for d in doms[:8] if d not in NEVER_BLOCK and d != sd]) if a}
    for l in r["links"]:
        a = ages.get(l["domain"])
        if a:
            l["domain_age"] = a
            if a.get("days") is not None and a["days"] < 60:
                l["flags"].append(("High", f"Link domain registered {a['days']} days ago."))
    # Safe Browsing: every final URL in one call
    if gkey:
        try:
            hits = gsb_lookup(gkey, list({l["final"] for l in r["links"] if l["final"].lower().startswith("http")}))
            for l in r["links"]:
                if l["final"] in hits:
                    l["gsb"] = hits[l["final"]]
                    l["flags"].insert(0, ("Critical", "Google Safe Browsing: " + ", ".join(hits[l["final"]])))
            L["safe_browsing"] = f"{len(hits)} of {len(r['links'])} links listed"
        except Exception as ex:
            r["errors"].append(str(ex)[:200])
    # urlscan.io: search existing public scans for each link domain (never submits)
    def us_target(l):       # on shared hosting (workers.dev, web.app ...) the whole host matters, not the platform's domain
        h = l.get("host") or ""
        return h if h and any(h == x or h.endswith("." + x) or (x in h and "." not in x) for x in ABUSED_HOSTS) else l["domain"]
    targets = [t for t in dict.fromkeys(us_target(l) for l in r["links"] if l.get("domain")) if t not in NEVER_BLOCK][:6]

    def us_one(dm):
        try:
            return dm, urlscan_search(ukey, dm), None
        except Exception as ex:
            return dm, None, ex

    def us_all():
        with concurrent.futures.ThreadPoolExecutor(3) as pool:
            for dm, us, ex in pool.map(us_one, targets):
                if ex:
                    r["errors"].append(f"urlscan.io {dm}: {ex}"[:200])
                    continue
                for l in r["links"]:
                    if l.get("domain") and us_target(l) == dm:
                        l["urlscan"] = us
                        if us["malicious"]:
                            l["flags"].insert(0, ("High", f"urlscan.io: {us['malicious']} earlier public scan(s) of {dm} marked malicious."))
    # VirusTotal: files first, then the sender's domain, then the riskiest link URLs, then link domains.
    # A free key allows 4 a minute, so a check uses 4 by default and never waits; a paid key (VT_PER_MIN above 4) gets 12.
    def vt_all():
        if not vt:
            return
        budget = int(c.get("VT_MAX_PER_CHECK") or (4 if vt.per_min <= 4 else 12))

        def take():
            nonlocal budget
            budget -= 1
            return budget >= 0
        for a in r["attachments"]:
            if a["size"] and take():
                try:
                    a["vt"] = VT.summary(vt.get(f"files/{a['sha256']}"), "file", a["sha256"])
                    if a["vt"].get("malicious", 0) >= 2:
                        a["flags"].insert(0, ("Critical", f"VirusTotal: {a['vt']['text']}"))
                except VTQuota as ex:
                    r["errors"].append(str(ex)[:200])
                    break
                except Exception as ex:
                    r["errors"].append(str(ex)[:200])
        if sd and sd not in FREEMAIL and sd not in NEVER_BLOCK and take():
            try:
                info["vt"] = VT.summary(vt.get(f"domains/{sd}"), "domain", sd)
                L.setdefault("vt_domains", {})[sd] = info["vt"]
            except Exception as ex:
                r["errors"].append(str(ex)[:200])
        rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
        seen = set()
        for l in sorted(r["links"], key=lambda l: (min([rank.get(f[0], 4) for f in l["flags"]] or [5]), -len(l["flags"]))):
            u = l["final"]
            if not u.lower().startswith("http") or u in seen or l["domain"] in NEVER_BLOCK:
                continue
            seen.add(u)
            if not take():
                break
            ident = base64.urlsafe_b64encode(u.encode()).decode().rstrip("=")
            try:
                l["vt"] = VT.summary(vt.get(f"urls/{ident}"), "url", hashlib.sha256(u.encode()).hexdigest())
                if l["vt"].get("malicious", 0) >= 2:
                    l["flags"].insert(0, ("Critical", f"VirusTotal: {l['vt']['text']}"))
            except VTQuota as ex:
                r["errors"].append(str(ex)[:200])
                break
            except Exception as ex:
                r["errors"].append(str(ex)[:200])
        for dm in doms:
            if dm in NEVER_BLOCK or dm in L.get("vt_domains", {}) or not take():
                continue
            try:
                s = VT.summary(vt.get(f"domains/{dm}"), "domain", dm)
                L.setdefault("vt_domains", {})[dm] = s
                if dm == sd:
                    info["vt"] = s
                for l in r["links"]:
                    if l["domain"] == dm:
                        l.setdefault("vt_domain", s)
            except VTQuota as ex:
                r["errors"].append(str(ex)[:200])
                break
            except Exception as ex:
                r["errors"].append(str(ex)[:200])
        L["vt_used"] = vt.used

    with concurrent.futures.ThreadPoolExecutor(2) as pool:      # urlscan.io and VirusTotal at the same time
        for f in [pool.submit(us_all), pool.submit(vt_all)]:
            f.result()


def prelim_verdict(r):
    """Rule-based fallback when the AI is unavailable."""
    sev = [s for s, _ in r["headers_analysis"]["flags"]]
    for l in r["links"]:
        sev += [s for s, _ in l["flags"]]
    for a in r["attachments"]:
        sev += [s for s, _ in a["flags"]]
    if any(a.get("clamav", {}).get("status") == "infected" for a in r["attachments"]) or r.get("clamav_whole", {}).get("status") == "infected":
        return {"verdict": "Malware", "confidence": "High", "risk": "Critical"}
    crit, high = sev.count("Critical"), sev.count("High")
    if crit:
        return {"verdict": "Phishing", "confidence": "Medium", "risk": "Critical" if crit > 1 else "High"}
    if high >= 2:
        return {"verdict": "Suspicious, unclear", "confidence": "Medium", "risk": "High"}
    if high:
        return {"verdict": "Suspicious, unclear", "confidence": "Low", "risk": "Medium"}
    return {"verdict": "Suspicious, unclear", "confidence": "Low", "risk": "Low"}


def sanitize_blocks(blocks, protected):
    out = []
    for b in blocks:
        v = (b.get("value") or "").strip().lower()
        t = b.get("type")
        if not v:
            continue
        dom = v.split("@")[-1] if t in ("Sender address", "Sender domain") else registrable(urllib.parse.urlsplit(v if "//" in v else "http://" + v).hostname or "")
        if dom in protected or registrable(dom) in protected:
            continue
        if t == "Sender domain" and (dom in NEVER_BLOCK or registrable(dom) in NEVER_BLOCK):
            b = {**b, "note": f"Not blocking the whole domain {dom} (shared provider); block the address instead."}
            if "@" not in v:
                continue
        if t == "URL" and registrable(dom) in NEVER_BLOCK:
            b = {**b, "note": "Shared platform: block the exact URL only, never the domain."}
        out.append(b)
    return out


def block_commands(blocks, cid):
    """Exchange Online PowerShell for the Tenant Allow/Block List. The technician runs these in the customer's tenant."""
    cmds = []
    note = f"m365tool email check {cid}"
    for b in blocks:
        v = b["value"].strip()
        if b["type"] in ("Sender address", "Sender domain"):
            cmds.append(f'New-TenantAllowBlockListItems -ListType Sender -Block -Entries "{v}" -NoExpiration -Notes "{note}"')
        elif b["type"] == "URL":
            cmds.append(f'New-TenantAllowBlockListItems -ListType Url -Block -Entries "{v}" -NoExpiration -Notes "{note}"')
        elif b["type"] == "File hash":
            cmds.append(f'New-TenantAllowBlockListItems -ListType FileHash -Block -Entries "{v}" -NoExpiration -Notes "{note}"')
    return cmds


def customer_email(r, c):
    ai = r.get("ai") or {}
    ce = ai.get("customer_email") or {}
    subj = ce.get("subject") or f"Re: {r['headers_analysis'].get('subject') or 'the email you sent us'}"
    body = (ce.get("body") or "").strip()
    if not body:
        return None
    return {"to": r.get("reply_to") or "", "subject": subj[:250], "body": body}     # signature is added when drafting


# ================================================================ signature (plain text, or HTML with an embedded logo)
SIG_HTML_FILE = f"{ROOT}/config/email-signature.html"
LOGO_FILE = f"{ROOT}/config/signature-logo"
LOGO_CID = "siglogo"
LOGO_TYPES = {b"\x89PNG\r\n\x1a\n": "image/png", b"\xff\xd8\xff": "image/jpeg", b"GIF87a": "image/gif", b"GIF89a": "image/gif"}
SIG_TAGS = {"a", "b", "strong", "i", "em", "u", "br", "p", "div", "span", "font", "table", "tbody", "thead", "tr", "td", "th",
            "img", "hr", "sub", "sup", "small", "big", "center", "h1", "h2", "h3", "h4", "ul", "ol", "li", "blockquote"}
SIG_ATTRS = {"style", "href", "src", "alt", "width", "height", "border", "cellpadding", "cellspacing", "align", "valign", "color",
             "face", "size", "colspan", "rowspan", "title", "target"}
SIG_DROP_CONTENT = {"script", "style", "head", "title", "xml", "object", "embed", "iframe", "form", "noscript", "svg", "math"}


class _Sanitizer(html.parser.HTMLParser):
    """Keeps formatting, links and images from a pasted signature (including Outlook's own .htm signature files);
    drops scripts, styles blocks, comments, event handlers and anything that could run or fetch code."""

    def __init__(self, has_logo):
        super().__init__(convert_charrefs=False)
        self.out, self.skip, self.has_logo, self.used_logo = [], 0, has_logo, False

    def _attrs(self, tag, attrs):
        keep = []
        for k, v in attrs:
            k = (k or "").lower()
            v = v or ""
            if k not in SIG_ATTRS or k.startswith("on"):
                continue
            if k == "style":
                decl = [d.strip() for d in v.split(";") if ":" in d]
                decl = [d for d in decl if not re.search(r"(?i)expression|url\s*\(|behavio|javascript|@import|-moz-binding|^mso-|\\", d)]
                v = ";".join(decl)
                if not v:
                    continue
            if k == "href" and not re.match(r"(?i)^(https?:|mailto:|tel:)", v.strip()):
                continue
            if k == "src":
                s = v.strip()
                if s.lower() == f"cid:{LOGO_CID}" or not re.match(r"(?i)^[a-z][a-z0-9+.-]*:", s):
                    s = f"cid:{LOGO_CID}"            # a local file (Outlook's signature folder) becomes the uploaded logo
                    self.used_logo = True
                elif not re.match(r"(?i)^https://", s):
                    return None                     # data:, http:, file: or unknown: drop the image
                v = s
            if k == "target":
                v = "_blank"
            keep.append(f' {k}="{html.escape(v, quote=True)}"')
        if tag == "img" and not any(a.startswith(" src=") for a in keep):
            return None
        return "".join(keep)

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in SIG_DROP_CONTENT:
            self.skip += 1
            return
        if self.skip or tag not in SIG_TAGS:
            return
        a = self._attrs(tag, attrs)
        if a is None:
            return
        self.out.append(f"<{tag}{a}>")

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag.lower() not in ("br", "img", "hr") and tag.lower() in SIG_TAGS and not self.skip:
            self.out.append(f"</{tag.lower()}>")

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in SIG_DROP_CONTENT:
            self.skip = max(0, self.skip - 1)
            return
        if not self.skip and tag in SIG_TAGS and tag not in ("br", "img", "hr"):
            self.out.append(f"</{tag}>")

    def handle_data(self, data):
        if not self.skip:
            self.out.append(html.escape(data, quote=False))

    def handle_entityref(self, name):
        if not self.skip:
            self.out.append(f"&{name};")

    def handle_charref(self, name):
        if not self.skip:
            self.out.append(f"&#{name};")


def sanitize_signature(s):
    s = re.sub(r"(?is)<!--.*?-->|<!\[if[^\]]*\]>|<!\[endif\]>", "", s or "")
    s = re.sub(r"(?is)^.*?<body[^>]*>", "", s) if re.search(r"(?i)<body", s) else s
    s = re.sub(r"(?is)</body>.*$", "", s)
    p = _Sanitizer(True)
    p.feed(s)
    p.close()
    out = "".join(p.out)
    out = re.sub(r"(?i)<(o|w|v):[^>]*>|</(o|w|v):[^>]*>", "", out)
    out = re.sub(r"(\s*<p>\s*(&nbsp;|\s)*</p>\s*){2,}", "<p>&nbsp;</p>", out).strip()
    return out[:60000]


def logo():
    """(bytes, content type) of the uploaded signature logo, or None."""
    try:
        data = open(LOGO_FILE, "rb").read()
    except OSError:
        return None
    ctype = next((t for magic, t in LOGO_TYPES.items() if data.startswith(magic)), None)
    return (data, ctype) if ctype else None


def save_logo(data):
    if len(data) > 1_000_000:
        raise ValueError("The logo is over 1 MB; use a smaller image (about 200-400 pixels wide is plenty).")
    if not any(data.startswith(m) for m in LOGO_TYPES):
        raise ValueError("Use a PNG, JPG or GIF image.")
    fd = os.open(LOGO_FILE + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(LOGO_FILE + ".tmp", LOGO_FILE)


def remove_logo():
    try:
        os.remove(LOGO_FILE)
    except FileNotFoundError:
        pass


def signature_html_source():
    try:
        return open(SIG_HTML_FILE, encoding="utf-8").read()
    except OSError:
        return ""


def save_signature_html(s):
    """Stores the signature as pasted (cleaned again every time it is used, so a logo uploaded later still lands
    where the signature puts it). Returns the cleaned version."""
    s = (s or "").replace("\r\n", "\n").strip()[:400000]
    clean = sanitize_signature(s) if s else ""
    fd = os.open(SIG_HTML_FILE + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(s)
    os.replace(SIG_HTML_FILE + ".tmp", SIG_HTML_FILE)
    return clean


def signature(c=None, logo_width=None):
    """What goes under a reply: {"text", "html", "inline": [(name, type, bytes, cid)]}.
    HTML signature if one is saved; otherwise the plain-text lines. The logo is added (embedded) when uploaded, either
    where the HTML signature places it or under the signature."""
    c = c or conf()
    text = (c.get("EMAILCHECK_SIGNATURE") or "").replace("\\n", "\n").strip()
    h = sanitize_signature(signature_html_source())
    lg = logo()
    width = int(logo_width or c.get("EMAILCHECK_LOGO_WIDTH") or 200)
    if not lg:
        h = re.sub(rf'<img[^>]*cid:{LOGO_CID}[^>]*>', "", h)          # signature places a logo that is not uploaded yet
    if not h and text:
        h = "<br>".join(html.escape(l) for l in text.split("\n"))
    if lg and f"cid:{LOGO_CID}" not in h:
        h += (f'<br><img src="cid:{LOGO_CID}" alt="logo" width="{width}" style="width:{width}px;height:auto">' if h or text else
              f'<img src="cid:{LOGO_CID}" alt="logo" width="{width}" style="width:{width}px;height:auto">')
    inline = [("signature-logo." + lg[1].split("/")[1].replace("jpeg", "jpg"), lg[1], lg[0], LOGO_CID)] if lg and f"cid:{LOGO_CID}" in h else []
    if not text and h:
        text = re.sub(r"\n{3,}", "\n\n", html.unescape(re.sub(r"(?i)<br\s*/?>|</p>|</div>|</tr>", "\n", re.sub(r"<img[^>]*>", "", h))))
        text = re.sub(r"<[^>]+>", "", text).strip()
    return {"text": text, "html": h, "inline": inline}


def reports_text(r):
    """Short text for FTC / CISA forms."""
    h = r["headers_analysis"]
    ai = r.get("ai") or {}
    lines = [f"Suspicious email received by a small-business client ({ai.get('verdict') or r['prelim']['verdict']}).",
             f"From: {h.get('from_name') or ''} <{h.get('from')}>", f"Subject: {h.get('subject')}", f"Date: {show_mail_date(h.get('date'))}"]
    if h.get("reply_to"):
        lines.append(f"Reply-To: {h['reply_to']}")
    if h.get("origin_ip"):
        lines.append(f"Originating IP: {h['origin_ip']}" + (f" ({h.get('origin_country')})" if h.get("origin_country") else ""))
    bad = []
    for l in r["links"]:
        if any(s in ("Critical", "High") for s, _ in l["flags"]):
            p = urllib.parse.urlsplit(l["final"])          # drop query and fragment: they often carry the victim's address
            u = urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, "", "")).replace("http", "hxxp", 1)
            if u not in bad:
                bad.append(u)
    if bad:
        lines.append("Malicious links: " + "; ".join(bad[:8]))
    hashes = [f"{a['name']} SHA-256 {a['sha256']}" for a in r["attachments"] if a.get("flags")][:5]
    if hashes:
        lines.append("Attachments: " + "; ".join(hashes))
    if ai.get("lure"):
        lines.append(f"Lure: {ai['lure']}")
    return "\n".join(lines)


def load(cid):
    conn = db(readonly=True)
    prepare_ro = conn.execute("SELECT name FROM sqlite_master WHERE name='email_checks'").fetchone()
    if not prepare_ro:
        return None
    conn.row_factory = None
    row = conn.execute("SELECT id, created, status, stage, filename, size, sha256, mode, subject, sender, reporter, reply_to, tenant_id, "
                       "verdict, confidence, risk, result, ai_cost, error, drafts FROM email_checks WHERE id=?", (cid,)).fetchone()
    if not row:
        return None
    keys = ["id", "created", "status", "stage", "filename", "size", "sha256", "mode", "subject", "sender", "reporter", "reply_to",
            "tenant_id", "verdict", "confidence", "risk", "result", "ai_cost", "error", "drafts"]
    d = dict(zip(keys, row))
    d["result"] = json.loads(d["result"]) if d["result"] else None
    d["drafts"] = json.loads(d["drafts"]) if d["drafts"] else {}
    return d


def original_bytes(cid):
    p = os.path.join(STORE, str(int(cid)), "original")
    return open(p, "rb").read() if os.path.exists(p) else None


def suspect_bytes(cid):
    """(bytes, file name) of the suspicious email itself: the attached original when it came wrapped in a forward."""
    d = os.path.join(STORE, str(int(cid)))
    for ext in (".msg", ".eml"):
        p = os.path.join(d, "suspect" + ext)
        if os.path.exists(p):
            return open(p, "rb").read(), "suspicious-email" + ext
    p = os.path.join(d, "original")
    if not os.path.exists(p):
        return None
    raw = open(p, "rb").read()
    if raw[:8] == OLE_MAGIC:
        return raw, "suspicious-email.msg"
    try:
        fn = load(cid)["filename"].lower()
    except Exception:
        fn = ""
    if fn.endswith(".txt") or fn == "pasted text":
        return raw, "suspicious-email-headers-and-text.txt"
    return raw, "suspicious-email.eml"


def save_drafts(cid, drafts):
    conn = db()
    conn.execute("UPDATE email_checks SET drafts=? WHERE id=?", (json.dumps(drafts), cid))
    conn.commit()


def prune(days=None):
    days = int(days or conf().get("EMAILCHECK_KEEP_DAYS") or 30)
    cutoff = time.time() - days * 86400
    n = 0
    if os.path.isdir(STORE):
        for name in os.listdir(STORE):
            p = os.path.join(STORE, name, "original")
            if os.path.exists(p) and os.path.getmtime(p) < cutoff:
                os.remove(p)
                n += 1
    return n


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "_static":
        static_main(sys.argv[2])
        sys.exit(0)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    if len(sys.argv) >= 3 and sys.argv[1] == "check":
        raw = open(sys.argv[2], "rb").read()
        cid = new_check(raw, os.path.basename(sys.argv[2]), sys.argv[3] if len(sys.argv) > 3 else "")
        run(cid)
        d = load(cid)
        print(json.dumps({k: d[k] for k in ("id", "status", "verdict", "confidence", "risk", "error")}, indent=1))
    elif len(sys.argv) >= 2 and sys.argv[1] == "prune":
        print(prune(), "original(s) removed")
    else:
        print(__doc__)
