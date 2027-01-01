#!/usr/bin/env python3
"""m365tool dev dashboard: drill-down pages over the collector's database, plus Settings and Email check.

Levels: all tenants -> one tenant -> category -> item -> raw record.
Listens on 127.0.0.1 only; reach it through an SSH tunnel.
"""
import collections, datetime as dt, hmac, html, json, os, re, secrets, sys, threading, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from m365lib import (day_range, db, iso, local_day, local_today, localize, parse, set_zone, show, show_mail_date, utcnow,
                     zone_abbr, zone_name)
import auth as AUTH, icons as IC, version as V
from icons import icon

HOST, PORT = "127.0.0.1", 8443
PAGE = 100
from findings import MODERN_CLIENTS
LOCAL = threading.local()


def con():
    if not hasattr(LOCAL, "c"):
        LOCAL.c = db(readonly=True)
        LOCAL.c.create_function("local_day", 1, local_day)      # calendar day in the viewer's time zone
    return LOCAL.c


def q(sql, *a):
    return con().execute(sql, a).fetchall()


def q1(sql, *a):
    r = con().execute(sql, a).fetchone()
    return r[0] if r else None


e = lambda s: html.escape("" if s is None else str(s))


def strip_tags(s):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", s or "")).strip()


def url(path, **params):
    p = {k: v for k, v in params.items() if v not in (None, "")}
    return path + ("?" + urllib.parse.urlencode(p) if p else "")


def a(href, text):
    return f'<a href="{e(href)}">{e(text)}</a>'


def when(s):
    if not s:
        return "—"
    return e(show(s))


def ago(s):
    if not s:
        return "never"
    d = utcnow() - parse(s)
    m = int(d.total_seconds() // 60)
    if m < 1:
        return "just now"
    if m < 90:
        return f"{m} min ago"
    if m < 60 * 48:
        return f"{m // 60} h ago"
    return f"{m // 1440} days ago"


def pct(n, d):
    return round(100 * n / d) if d else 0


import findings as F
from findings import (SEV_ORDER, USER_FILTERS, findings, posture, snap,
                      user_filter)
F.use(con)


EVENT_OPS = {k: (F.EVENT_LABELS[k], v) for k, v in F.EVENT_RULES.items()}


# ---------------------------------------------------------------- rendering helpers
CSS = """
:root{--bg:#eef2f6;--card:#fff;--ink:#1b2333;--muted:#525c6c;--line:#d5dce6;--accent:#1d4ed8;--navy:#1e3a5f;
--teal:#0f766e;--crit:#b42318;--high:#c4320a;--med:#b54708;--low:#175cd3;--info:#4b5565;--ok:#067647}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;
background:var(--bg);color:var(--ink)}a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
header{background:#14213d;color:#fff;border-bottom:3px solid var(--teal);padding:10px 24px;display:flex;flex-wrap:wrap;gap:6px 20px;align-items:center}header a,header b{white-space:nowrap}
header b{font-size:15px}header a{color:#dbe4f5}header a:hover{color:#fff}header .sp{flex:1}header .muted{color:#aab6cc}
.crumbs{padding:12px 24px 0;color:var(--muted)}.crumbs a{color:var(--muted)}.crumbs span{margin:0 6px}
main{padding:12px 24px 40px;max-width:1400px}h1{font-size:22px;margin:4px 0 4px;color:var(--navy)}
h2{font-size:16px;margin:24px 0 8px;color:var(--navy);border-left:4px solid var(--teal);padding-left:8px}.card h2{margin-top:4px}
.sub{color:var(--muted);margin-bottom:12px}
nav.tabs{display:flex;gap:6px;flex-wrap:wrap;margin:10px 0 14px}
nav.tabs a{padding:6px 13px;color:var(--navy);background:#dde5f0;border-radius:8px;font-weight:500}
nav.tabs a:hover{background:#cbd7e8;text-decoration:none}
nav.tabs a.on{color:#fff;background:var(--accent);font-weight:600}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));gap:10px}
.tile{background:var(--card);border:1px solid var(--line);border-top:3px solid var(--accent);border-radius:8px;padding:12px 14px;
display:block;color:inherit;box-shadow:0 1px 2px rgba(16,24,40,.05)}
a.tile:hover{border-color:var(--accent);text-decoration:none}
.tile .k{color:var(--muted);font-size:12px}.tile .v{font-size:24px;font-weight:650;margin-top:2px}
.tile .s{color:var(--muted);font-size:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px;margin-bottom:12px;box-shadow:0 1px 2px rgba(16,24,40,.05)}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:12px}@media(max-width:900px){.grid2{grid-template-columns:1fr}}
table{border-collapse:collapse;width:100%;background:var(--card)}th,td{text-align:left;padding:6px 10px;
border-bottom:1px solid var(--line);vertical-align:top}th{font-size:12px;color:#344054;font-weight:600;background:#e6edf5}tr:hover td{background:#f3f6fb}
td.t{white-space:nowrap}th.can{cursor:pointer;user-select:none}th.can:hover,th a.sorth:hover{color:var(--accent)}th a.sorth{color:inherit}th .dir{font-size:10px}
form.hist .row{display:flex;flex-wrap:wrap;gap:10px 14px;align-items:flex-end}form.hist label{display:block;font-size:12px;color:var(--muted)}
form.hist input[type=search],form.hist input[type=date],form.hist select{display:block;margin-top:3px;padding:7px 9px;border:1px solid var(--line);border-radius:6px;font:inherit;background:#fff;color:var(--ink)}
form.hist input.big{width:min(520px,80vw)}form.hist .ck{display:flex;gap:6px;align-items:center;font-size:13px;color:var(--ink);padding-bottom:8px}
.answer li{margin:5px 0}.wrap{overflow-wrap:anywhere}td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}.tw{border:1px solid var(--line);border-radius:8px;overflow:auto;box-shadow:0 1px 2px rgba(16,24,40,.05)}
.sev{display:inline-block;min-width:64px;text-align:center;border-radius:10px;padding:1px 8px;font-size:12px;font-weight:600;color:#fff}
.Critical{background:var(--crit)}.High{background:var(--high)}.Medium{background:var(--med)}.Low{background:var(--low)}
.Info{background:var(--info)}.okb{background:var(--ok)}
.pill{display:inline-block;border:1px solid #b9c6d8;border-radius:12px;padding:2px 10px;margin:0 6px 6px 0;color:var(--navy);background:#fff}
.pill:hover{border-color:var(--navy);text-decoration:none}.pill.on{background:var(--navy);color:#fff;border-color:var(--navy)}
nav.cattabs{margin-top:6px;padding:10px;background:#e3eaf3;border-radius:10px}
nav.cattabs a{padding:5px 10px;background:#fff;border:1px solid #c9d4e3;color:var(--navy)}nav.cattabs a:hover{background:#f0f4fa}
nav.cattabs a.on{background:var(--teal);border-color:var(--teal);color:#fff}nav.cattabs .muted{font-size:11px}
nav.cattabs a.on .muted{color:#ccfbf1}
form.msearch{max-width:760px}form.msearch label input[type=text]{display:block;margin-top:3px}form.msearch .dates{display:flex;gap:16px}form.msearch input[type=date]{padding:5px 8px;
border:1px solid var(--line);border-radius:6px;font:inherit}.msg.bad{border-color:#f5b5ae}
form.rfind{display:flex;gap:8px;align-items:center;margin:8px 0}form.rfind input{flex:1;max-width:520px;padding:6px 8px;
border:1px solid var(--line);border-radius:6px;font:inherit}
.bar{height:8px;background:var(--accent);border-radius:4px;min-width:2px}.muted{color:var(--muted)}
pre{background:#0b1020;color:#d1e0ff;padding:14px;border-radius:8px;overflow:auto;font-size:12px;line-height:1.4}
.quar{border-left:6px solid var(--med);background:#fffaf0}.quar.q-held,.quar.q-deleted,.quar.q-expired{border-left-color:var(--crit);background:#fff5f4}
.quar h2{margin-top:0}.quar tr:first-child:has(th:empty){display:none}.quar .sev{padding:2px 10px}tr:has(.k-sophos) td{background:#fff6e5}
.legend span{display:inline-flex;align-items:center;gap:5px;margin-right:14px;font-size:12px;color:var(--muted)}
.legend i{width:10px;height:10px;border-radius:2px;display:inline-block}
.kv td:first-child{color:var(--muted);width:220px}
.mtalert{display:flex;flex-wrap:wrap;gap:6px 14px;align-items:center;padding:10px 24px;color:#fff;background:#b42318;
animation:mtflash 1.2s ease-in-out infinite}.mtalert[hidden]{display:none}.mtalert a{color:#fff;text-decoration:underline}
.mtalert .mtk{letter-spacing:.06em}.mtalert .mtl{display:flex;flex-wrap:wrap;gap:4px 14px}.mtalert .sp{flex:1}
.mtalert button{font:inherit;color:#b42318;background:#fff;border:0;border-radius:6px;padding:4px 10px;cursor:pointer}
@keyframes mtflash{0%,100%{background:#b42318}50%{background:#6e0f09}}
@media(prefers-reduced-motion:reduce){.mtalert{animation:none;outline:4px solid #fda29b;outline-offset:-4px}}
.badge{display:inline-block;min-width:18px;text-align:center;border-radius:9px;padding:0 6px;margin-left:4px;font-size:12px;
font-weight:700;background:var(--high);color:#fff}ul.why{margin:0;padding-left:18px}
form.set label{display:block;font-weight:600;margin:10px 0 3px}form.set .hint{color:var(--muted);font-size:12px;font-weight:400}
form.set input[type=text],form.set input[type=password],form.set input[type=email],form.set select{width:100%;max-width:520px;
padding:6px 8px;border:1px solid var(--line);border-radius:6px;font:inherit;background:#fff}
form.set fieldset{border:1px solid var(--line);border-radius:8px;padding:6px 14px 14px;margin:12px 0}
form.set legend{font-weight:650;padding:0 6px}.btn{font:inherit;padding:6px 14px;border-radius:6px;border:1px solid var(--accent);
background:var(--accent);color:#fff;cursor:pointer;margin:12px 8px 0 0}.btn.sec{background:#fff;color:var(--accent)}.btn:hover{filter:brightness(.92)}
.msg{padding:10px 14px;border-radius:8px;margin-bottom:12px;background:#e0ecfb;color:var(--navy);border:1px solid #c3d6f2}.msg.ok{background:#dcfae6;color:#05603a}.msg.bad{background:#fee4e2;color:#912018}
.radio{display:block;margin:4px 0}.radio input{margin-right:6px}form.inline{display:inline}
.i{width:16px;height:16px;flex:none;vertical-align:-3px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
header a,nav.tabs a,.btn{display:inline-flex;align-items:center;gap:6px}header a .i{opacity:.85}legend .i{margin-right:6px}
header a.brand{color:#fff;gap:8px}header a.brand:hover{text-decoration:none}header .ilogo{width:26px;height:26px}
header .ver{color:#aab6cc;font-size:12px}header .who{color:#dbe4f5;display:inline-flex;align-items:center;gap:6px;white-space:nowrap}
.linkbtn{font:inherit;background:none;border:1px solid #4a5a7d;border-radius:6px;color:#dbe4f5;padding:2px 10px;cursor:pointer}.linkbtn:hover{color:#fff;border-color:#aab6cc}
.loginbox{max-width:440px;margin:12vh auto;padding:0 16px}.loginbox .card{padding:28px 32px;text-align:center}.loginbox .ilogo{width:64px;height:64px}
.loginbox h1{margin:8px 0 12px}.loginbox .btn{margin:14px 0 6px}.small{font-size:12px}
.ico .i{width:17px;height:17px;vertical-align:-4px;color:var(--navy)}
.ico.k-sophos .i,.ico.k-quarantine .i,.ico.k-purged .i,.ico.k-deleted .i{color:var(--crit)}.ico.k-verdict .i{color:var(--teal)}
dialog.about{border:0;border-radius:12px;padding:0;width:500px;max-width:calc(100vw - 32px);box-shadow:0 20px 60px rgba(16,24,40,.35)}
dialog.about::backdrop{background:rgba(15,23,42,.55)}
.aboutbox{background:#fff;color:#1b2333;padding:30px;text-align:center}.aboutbox .name{display:flex;align-items:center;justify-content:center;gap:10px;margin-bottom:20px}
.aboutbox .name svg{width:48px;height:48px}.aboutbox .name b{font-size:32px;color:var(--navy)}.aboutbox .line{display:block;width:max-content;max-width:100%;margin:0 auto 5px;font-size:13px}
.aboutbox .desc{font-size:14px;margin-bottom:15px}.aboutbox .lic{color:var(--muted);margin-bottom:15px}
.aboutbox img{display:block;margin:30px auto 20px;max-width:100%;height:auto}.aboutbox .btn{width:100px;justify-content:center;margin:0}
.drop{display:flex;gap:16px;align-items:center;border:2px dashed #9fb3cc;border-radius:10px;padding:22px;background:#f6f9fc;cursor:pointer}
.drop:hover,.drop.over{border-color:var(--teal);background:#ecfdf8}.drop.has{border-style:solid;border-color:var(--teal)}
.drop .i.big{width:44px;height:44px;flex:none}.drop .fname{margin-top:6px;font-weight:600;color:var(--navy)}
.ecup textarea,form.set textarea{width:100%;max-width:900px;box-sizing:border-box;font:12px/1.4 ui-monospace,Consolas,monospace;padding:8px;
border:1px solid var(--line);border-radius:6px}.ecup label{display:block;margin:14px 0 4px}.ecup input[type=email]{width:100%;max-width:420px;padding:6px 8px;border:1px solid var(--line);border-radius:6px;font:inherit}
form.ecreply textarea{font:14px/1.45 Calibri,Arial,sans-serif}
.verdict{border-left:6px solid var(--info)}.verdict.v-Critical{border-left-color:var(--crit);background:#fff5f4}.verdict.v-High{border-left-color:var(--high)}
.verdict.v-Medium{border-left-color:var(--med)}.verdict.v-okb{border-left-color:var(--ok);background:#f2fbf6}.verdict .vline{display:flex;gap:10px;align-items:center}
.verdict .vline .sev{font-size:14px;padding:3px 12px}.verdict .vhead{font-size:17px;font-weight:600;margin-top:8px;color:var(--navy)}
code.url,code.hash{word-break:break-all;font-size:12px}.copyrow{margin-bottom:-6px}.copyrow .btn{margin-top:4px}
.siglogo{display:flex;align-items:center;gap:12px;flex-wrap:wrap}.siglogo img{max-height:120px;border:1px solid var(--line);border-radius:6px;padding:4px;background:#fff}
.sigprev{margin-top:8px;padding:12px;background:#fff;border:1px solid var(--line);border-radius:6px;font:11pt Calibri,Arial,sans-serif;color:#000}
.titlebar{display:flex;align-items:center;gap:12px}.back{display:inline-flex;align-items:center;justify-content:center;width:34px;height:34px;border-radius:8px;border:1px solid var(--line);background:var(--card);font-size:20px;color:var(--ink)}.back:hover{border-color:var(--accent);text-decoration:none}svg a rect:hover{opacity:.75}.pager{margin:10px 0}.pager a{margin-right:12px}
"""

PALETTE = ["#2563eb", "#0e9f6e", "#f59e0b", "#8b5cf6", "#ef4444", "#06b6d4", "#64748b"]


NAV_JS = """(function(){
  // times are shown in this computer's time zone: tell the server which one, and redraw once when it changed
  try {
    var tz = Intl.DateTimeFormat().resolvedOptions().timeZone || '', have = (document.cookie.match(/(?:^|; )m365tool_tz=([^;]*)/) || [])[1];
    if (/^[A-Za-z0-9_+\\/-]{1,64}$/.test(tz) && tz !== have) {
      document.cookie = 'm365tool_tz=' + tz + '; path=/; max-age=31536000; samesite=strict';
      if (document.cookie.indexOf('m365tool_tz=' + tz) >= 0) { location.reload(); return; }
    }
  } catch (x) {}
  sortable();
  var b = document.getElementById('back');
  function goBack(){
    var same = document.referrer && document.referrer.indexOf(location.origin + '/') === 0;
    if (same && history.length > 1) { history.back(); }
    else if (b) { location.href = b.getAttribute('href'); }
  }
  document.addEventListener('keydown', function(ev){
    if (document.querySelector('dialog[open]')) return;       // Esc closes the open dialog instead
    var t = ev.target;                                         // Esc while typing in a field never leaves the page
    if (t && t.closest && t.closest('input,textarea,select,[contenteditable]')) return;
    if (ev.key === 'Escape' && !ev.ctrlKey && !ev.altKey && !ev.metaKey && !ev.shiftKey) { ev.preventDefault(); goBack(); }
  });
  if (b) b.addEventListener('click', function(ev){
    if (ev.button === 0 && !ev.ctrlKey && !ev.metaKey && !ev.shiftKey) { ev.preventDefault(); goBack(); }
  });
})();
/* A question to the AI takes a few seconds: say so, and do not send it twice. */
document.addEventListener('submit', function(ev){
  var b = ev.submitter; if (!b || !b.getAttribute('data-busy')) return;
  if (b.disabled) { ev.preventDefault(); return; }
  setTimeout(function(){ var was = b.textContent; b.disabled = true; b.textContent = b.getAttribute('data-busy');
    window.addEventListener('pageshow', function(){ b.disabled = false; b.textContent = was; }); }, 0);
});
/* Lists: click a heading to sort. Long lists that come in pages (.srv) are sorted by the server instead. */
function sortable(){
  var SEV = {critical: 0, high: 1, medium: 2, low: 3, info: 4, ok: 5};
  function key(td){
    var s = (td ? td.textContent : '').replace(/\\s+/g, ' ').trim(), m;
    if (s === '' || s === '—' || s === '?' || /^never$/i.test(s)) return null;
    if ((m = s.match(/^(\\d{4}-\\d\\d-\\d\\d)(?: (\\d{1,2})(?::(\\d\\d))?(?::(\\d\\d))? ([AP]M))?/)))
      return [1, m[1] + (m[2] ? ('0' + (m[2] % 12 + (m[5] === 'PM' ? 12 : 0))).slice(-2) + (m[3] || '00') + (m[4] || '00') : '')];
    if (/^just now/.test(s)) return [0, 0];                              // "5 min ago" counts as minus 5 minutes: newest is largest
    if ((m = s.match(/^(\\d+) ?(s|sec|min|h|hour|d|day)s?( ago)?$/))) return [0, (m[3] ? -1 : 1) * m[1] * {s: 1, sec: 1, min: 60, h: 3600, hour: 3600, d: 86400, day: 86400}[m[2]]];
    if ((m = s.match(/^-?[\\d,]+(\\.\\d+)?(?= ?(%|KB|MB|GB)?$)/))) return [0, parseFloat(m[0].replace(/,/g, '')) * ({KB: 1e3, MB: 1e6, GB: 1e9}[m[2]] || 1)];
    var w = s.toLowerCase();
    if (td.querySelector('.sev') && SEV.hasOwnProperty(w)) return [0, SEV[w]];
    return [2, w];
  }
  var saved = (history.state && history.state.sorts) || {};
  document.querySelectorAll('.tw:not(.srv) > table:not(.kv)').forEach(function(t, n){
    var head = t.rows[0]; if (!head || t.rows.length < 3) return;
    function run(i, desc){
      var rows = Array.prototype.slice.call(t.rows, 1).map(function(r, j){ return {r: r, k: key(r.cells[i]), j: j}; });
      rows.sort(function(x, y){
        if (!x.k || !y.k) return x.k ? -1 : y.k ? 1 : x.j - y.j;          // empty cells stay at the bottom
        var c = x.k[0] - y.k[0] || (x.k[0] === 2 ? x.k[1].localeCompare(y.k[1], undefined, {numeric: true}) : x.k[1] < y.k[1] ? -1 : x.k[1] > y.k[1] ? 1 : 0);
        return (desc ? -c : c) || x.j - y.j;
      });
      rows.forEach(function(x){ x.r.parentNode.appendChild(x.r); });
      head.querySelectorAll('.dir').forEach(function(d){ d.remove(); });
      var d = document.createElement('span'); d.className = 'dir'; d.textContent = desc ? ' \\u25bc' : ' \\u25b2'; head.cells[i].appendChild(d);
      t.setAttribute('data-sort', i + (desc ? 'd' : 'a'));
    }
    Array.prototype.forEach.call(head.cells, function(th, i){
      if (!th.textContent.trim()) return;
      th.className += ' can'; th.title = 'Sort by this column'; th.tabIndex = 0;
      function go(){
        var was = t.getAttribute('data-sort'), k = null;
        for (var j = 1; j < t.rows.length && !k; j++) k = key(t.rows[j].cells[i]);
        var first = k && k[0] !== 2 && !t.rows[1].cells[i].querySelector('.sev');      // numbers and times: largest or newest first
        var desc = was === i + 'a' ? true : was === i + 'd' ? false : !!first;
        run(i, desc);
        saved[n] = [i, desc]; try { history.replaceState({sorts: saved}, ''); } catch (x) {}   // kept when you come back to this page
      }
      th.addEventListener('click', go);
      th.addEventListener('keydown', function(ev){ if (ev.key === 'Enter') go(); });
    });
    if (saved[n] && head.cells[saved[n][0]]) run(saved[n][0], saved[n][1]);
  });
  document.querySelectorAll('a.sorth').forEach(function(x){              // re-sorting is not a new step for Back and Esc
    x.addEventListener('click', function(ev){ if (ev.button === 0 && !ev.ctrlKey && !ev.metaKey && !ev.shiftKey) { ev.preventDefault(); location.replace(x.href); } });
  });
}
/* Copy buttons: data-copy names the element whose text (or value) goes to the clipboard. */
document.querySelectorAll('[data-copy]').forEach(function(btn){
  btn.addEventListener('click', function(){
    var el = document.getElementById(btn.getAttribute('data-copy')); if (!el) return;
    var txt = el.value !== undefined && el.tagName !== 'PRE' ? el.value : el.textContent;
    navigator.clipboard.writeText(txt).then(function(){ var o = btn.textContent; btn.textContent = 'Copied'; setTimeout(function(){ btn.textContent = o; }, 1500); });
  });
});
/* Email check drop box: drop or choose a file, paste a copied file, or paste headers + text; uploads the raw bytes. */
(function(){
  var z = document.getElementById('ecdrop'); if (!z) return;
  var ta = document.getElementById('ecpaste'), rt = document.getElementById('ecreply'), st = document.getElementById('ecstatus'),
      go = document.getElementById('ecgo'), max = +z.getAttribute('data-max'), picked = null;
  var fi = document.createElement('input'); fi.type = 'file'; fi.accept = '.eml,.msg,message/rfc822,application/vnd.ms-outlook,*/*'; fi.hidden = true;
  z.appendChild(fi);
  function show(t, bad){ st.textContent = t; st.className = 'msg' + (bad ? ' bad' : ''); st.hidden = false; }
  function pick(f){ if (!f) return; picked = f; z.classList.add('has');
    z.querySelector('.fname').textContent = 'Ready: ' + f.name + ' (' + Math.max(1, Math.round(f.size / 1024)) + ' KB). Click "Check this email".'; }
  z.addEventListener('dragover', function(ev){ ev.preventDefault(); z.classList.add('over'); });
  z.addEventListener('dragleave', function(){ z.classList.remove('over'); });
  z.addEventListener('drop', function(ev){
    ev.preventDefault(); z.classList.remove('over');
    var dt = ev.dataTransfer;
    if (dt.files && dt.files.length) { pick(dt.files[0]); }
    else { var t = dt.getData('text/plain'); if (t) { ta.value = t; show('Dropped text was put in the paste box.'); } else show('Nothing usable was dropped. In Outlook, drag the attachment, or save it and drop the file.', true); }
  });
  z.addEventListener('click', function(ev){ if (ev.target !== fi) fi.click(); });
  z.addEventListener('keydown', function(ev){ if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); fi.click(); } });
  fi.addEventListener('change', function(){ pick(fi.files[0]); });
  document.addEventListener('paste', function(ev){
    var f = ev.clipboardData && ev.clipboardData.files;
    if (f && f.length && ev.target !== ta) { ev.preventDefault(); pick(f[0]); }
  });
  go.addEventListener('click', function(){
    var body, name;
    if (picked) { body = picked; name = picked.name; }
    else if (ta.value.trim()) { body = new Blob([ta.value], {type: 'text/plain'}); name = 'pasted.txt'; }
    else { show('Drop or choose the email first, or paste its headers and text.', true); return; }
    if (body.size > max) { show('Too big: the limit is ' + Math.round(max / 1048576) + ' MB.', true); return; }
    go.disabled = true; show('Uploading…');
    fetch('/email-check/upload', {method: 'POST', body: body, headers: {'Content-Type': 'application/octet-stream',
          'X-CSRF': z.getAttribute('data-csrf'), 'X-Filename': encodeURIComponent(name), 'X-Reply-To': rt.value.trim()}})
      .then(function(r){ return r.json().then(function(j){ return {ok: r.ok, j: j}; }); })
      .then(function(x){ if (x.ok && x.j.id) location.href = '/email-check/' + x.j.id; else { go.disabled = false; show(x.j.error || 'Upload failed.', true); } })
      .catch(function(err){ go.disabled = false; show('Upload failed: ' + err, true); });
  });
})();
/* Signature logo upload (Settings > Email check). */
(function(){
  var b = document.getElementById('siglogobtn'); if (!b) return;
  var m = document.getElementById('siglogomsg');
  var fi = document.createElement('input'); fi.type = 'file'; fi.accept = 'image/png,image/jpeg,image/gif'; fi.hidden = true; b.after(fi);
  b.addEventListener('click', function(){ fi.click(); });
  fi.addEventListener('change', function(){
    var f = fi.files[0]; if (!f) return;
    m.textContent = 'Uploading…';
    fetch('/settings/emailcheck/logo', {method: 'POST', body: f, headers: {'Content-Type': 'application/octet-stream', 'X-CSRF': b.getAttribute('data-csrf')}})
      .then(function(r){ return r.json(); })
      .then(function(j){ if (j.ok) { location.hash = 'emailcheck'; location.reload(); } else m.textContent = j.error || 'Upload failed.'; })
      .catch(function(err){ m.textContent = 'Upload failed: ' + err; });
  });
})();
/* About box: opens over the current page; OK, Esc or a click outside closes it. The logo is about 84% as wide as the
   widest line of text (never wider than the box); its height follows, so the shape stays the same. */
(function(){
  var d = document.getElementById('about'), l = document.getElementById('aboutlink');
  if (!d || !d.showModal) return;
  function fit(){
    var w = 0; d.querySelectorAll('.aboutbox .line').forEach(function(x){ w = Math.max(w, x.getBoundingClientRect().width); });
    var img = d.querySelector('img.logo'); if (img && w) img.style.maxWidth = Math.round(w * 0.84375) + 'px';
  }
  function open(ev){ if (ev) ev.preventDefault(); d.showModal(); fit(); document.getElementById('aboutok').focus(); }
  if (l) l.addEventListener('click', function(ev){ if (ev.button === 0 && !ev.ctrlKey && !ev.metaKey && !ev.shiftKey) open(ev); });
  document.querySelectorAll('header a.ver').forEach(function(v){ v.addEventListener('click', open); });
  document.getElementById('aboutok').addEventListener('click', function(){ d.close(); });
  d.addEventListener('click', function(ev){ if (ev.target === d) d.close(); });
})();
(function(){
  var img = document.querySelector('main .aboutbox img.logo');
  if (!img) return;
  var w = 0; document.querySelectorAll('main .aboutbox .line').forEach(function(x){ w = Math.max(w, x.getBoundingClientRect().width); });
  if (w) img.style.maxWidth = Math.round(w * 0.84375) + 'px';
})();
/* Mail threat banner: flashes on every page while a suspicious rule or forward is open. "Hide for 15 min" hides it in
   this browser only; it comes back after 15 minutes, or at once when a new threat appears, until each is gone or marked as expected. */
(function(){
  var KEY = 'm365tool.mailThreatHide', HIDE_MS = 15 * 60 * 1000;
  function box(){ return document.getElementById('mtalert'); }
  function hideState(){ try { return JSON.parse(localStorage.getItem(KEY) || '{}'); } catch (e) { return {}; } }
  function apply(){
    var bx = box(); if (!bx) return;
    var h = hideState();
    var snoozed = h.sig === bx.getAttribute('data-sig') && h.until > Date.now();
    bx.hidden = snoozed || bx.getAttribute('data-count') === '0';
  }
  function el(tag, text, attrs){
    var n = document.createElement(tag); if (text) n.textContent = text;
    for (var k in (attrs || {})) n.setAttribute(k, attrs[k]);
    return n;
  }
  function render(d){
    var bx = box(); if (!bx) return;
    bx.setAttribute('data-sig', d.sig); bx.setAttribute('data-count', String(d.count));
    while (bx.firstChild) bx.removeChild(bx.firstChild);
    if (!d.count) return;
    bx.appendChild(el('b', 'HIGH ALERT', {'class': 'mtk'}));
    bx.appendChild(el('span', d.title));
    var l = el('span', '', {'class': 'mtl'});
    d.items.forEach(function(i){ l.appendChild(el('a', i.text, {href: i.href})); });
    bx.appendChild(l);
    bx.appendChild(el('span', '', {'class': 'sp'}));
    bx.appendChild(el('a', 'See all', {href: '/mail-threats'}));
    bx.appendChild(el('button', 'Hide for 15 min', {id: 'mthide', type: 'button'}));
  }
  document.addEventListener('click', function(ev){
    if (ev.target && ev.target.id === 'mthide') {
      localStorage.setItem(KEY, JSON.stringify({sig: box().getAttribute('data-sig'), until: Date.now() + HIDE_MS}));
      apply();
    }
  });
  function poll(){
    if (!window.fetch) return;
    fetch('/api/mail-threats', {cache: 'no-store'}).then(function(r){ return r.json(); }).then(function(d){
      var bx = box(); if (bx && bx.getAttribute('data-sig') !== d.sig) render(d);
      apply();
    }).catch(function(){});
  }
  apply();
  setInterval(apply, 15000);
  setInterval(poll, 60000);
})();"""


def mail_threat_rows(tid=None, status="open"):
    try:
        sql = ("SELECT m.*, t.name AS tname FROM mail_threats m LEFT JOIN tenants t USING (tenant_id) WHERE 1=1" +
               (" AND m.tenant_id=?" if tid else "") + ("" if status == "all" else " AND m.status=?") +
               " ORDER BY m.status='open' DESC, CASE m.sev WHEN 'Critical' THEN 0 ELSE 1 END, m.last_seen DESC")
        return [dict(r) for r in q(sql, *([tid] if tid else []), *([] if status == "all" else [status]))]
    except Exception:              # the alert engine has not created the table yet
        return []


def threat_label(t):
    return {"inbox_rule": f'inbox rule "{t["rule_name"]}"', "mailbox_forward": "mailbox forwarding",
            "transport_rule": f'mail flow rule "{t["rule_name"]}"'}.get(t["kind"], t["kind"])


def mail_threat_summary():
    """What the banner shows; the same data feeds /api/mail-threats so open pages update themselves."""
    rows = mail_threat_rows()
    sig = ",".join(f'{t["id"]}{t["sev"][0]}' for t in sorted(rows, key=lambda t: t["id"]))
    title = (f'{len(rows)} suspicious mailbox rule(s) or forward(s) open' +
             (", mail leaving the organization" if any(t["sev"] == "Critical" for t in rows) else "")) if rows else ""
    items = [{"href": f'/t/{t["tenant_id"]}/mail-threat/{t["id"]}', "text": f'{t["mailbox"]}: {threat_label(t)}'}
             for t in rows[:4]]
    return {"sig": sig or "none", "count": len(rows), "title": title, "items": items}


def mail_banner(s):
    attrs = f'id="mtalert" class="mtalert" role="alert" data-sig="{e(s["sig"])}" data-count="{s["count"]}"'
    if not s["count"]:
        return f'<div {attrs} hidden></div>'
    links = "".join(a(i["href"], i["text"]) for i in s["items"])
    return (f'<div {attrs}><b class="mtk">HIGH ALERT</b><span>{e(s["title"])}</span><span class="mtl">{links}</span>'
            f'<span class="sp"></span><a href="/mail-threats">See all</a>'
            f'<button id="mthide" type="button">Hide for 15 min</button></div>')


ICON_LINKS = ('<link rel="icon" type="image/svg+xml" href="/static/m365tool.svg"><link rel="icon" sizes="any" href="/favicon.ico">'
              '<link rel="apple-touch-icon" href="/static/m365tool-180.png"><link rel="manifest" href="/static/m365tool.webmanifest">')


def about_box(dialog=False):
    """Same layout as our desktop tools' About box: icon and name, description, version, build date, license,
    copyright, The Steele Group logo (about 84% of the widest line), OK."""
    ok = ('<button class="btn" id="aboutok" type="button">OK</button>' if dialog else
          '<a class="btn" href="/">OK</a>')
    return (f'<div class="aboutbox"><div class="name">{icon("app", "")}<b>{e(V.PRODUCT)}</b></div>'
            f'<span class="line desc">{e(V.DESCRIPTION)}</span><span class="line">{e(V.display_version())}</span>'
            f'<span class="line">{e(V.display_build_date())}</span><span class="line lic">{e(V.LICENSE)}</span>'
            f'<span class="line">{e(V.COPYRIGHT)}</span>'
            f'<img class="logo" src="/static/SteeleGroupLogo.png" alt="{e(V.COMPANY)}" width="600" height="150">{ok}</div>')


def p_about(_):
    return page("About m365tool", [("/", "All tenants"), (None, "About")],
                f'<div class="card" style="max-width:500px;padding:0;overflow:hidden">{about_box()}</div>')


def page(title, crumbs, body, sub="", refresh=None):
    cr = '<span>›</span>'.join(a(h, t) if h else e(t) for h, t in crumbs)
    parents = [h for h, _ in crumbs if h]
    up = parents[-1] if parents else "/"
    back = "" if title == "All tenants" and len(crumbs) == 1 else \
        f'<a id="back" class="back" href="{e(up)}" title="Back to the page you came from (Esc)">{icon("back", label="Back")}</a>'
    mts = mail_threat_summary()
    badge = f'<span class="badge">{mts["count"]}</span>' if mts["count"] else ""
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>{e(title)} · m365tool</title>
<meta name="viewport" content="width=device-width,initial-scale=1">{f'<meta http-equiv="refresh" content="{int(refresh)}">' if refresh else ""}{ICON_LINKS}<style>{CSS}</style></head><body>
{IC.sprite()}<header><a class="brand" href="/" title="{e(V.PRODUCT)} {e(V.display_version())}">{icon("app", "ilogo")}<b>m365tool</b></a>
<a href="/">{icon("tenants")}All tenants</a><a href="/findings">{icon("findings")}All findings</a><a href="/mail-threats">{icon("mailthreat")}Mail threats{badge}</a><a href="/search">{icon("search")}Search</a><a href="/reports">{icon("reports")}Reports</a><a href="/email-check">{icon("verdict")}Email check</a><a href="/alerts">{icon("alerts")}Alerts</a><a href="/health">{icon("health")}Collector health</a><a href="/settings">{icon("settings")}Settings</a><a id="aboutlink" href="/about">{icon("about")}About</a>
<span class="sp"></span><span class="muted">dev · tenant read-only · times {e(zone_abbr())} · Esc = back</span><a class="ver" href="/about" title="About m365tool">v{e(V.SHORT)} · Build {V.BUILD}</a>{who_box()}</header>
{mail_banner(mts)}<div class="crumbs">{cr}</div><main><div class="titlebar">{back}<h1>{e(title)}</h1></div>
{f'<div class="sub">{sub}</div>' if sub else ''}{body}</main><dialog id="about" class="about" aria-label="About m365tool">{about_box(True)}</dialog><script src="/static/nav.js"></script></body></html>"""


def who_box():
    s = getattr(LOCAL, "sess", None)
    if not s:
        return ""
    return (f'<span class="who" title="{e(s["email"])} · {e(AUTH.ROLE_NAMES.get(s["role"], s["role"]))}">{icon("user")}{e(s["name"] or s["email"])}</span>'
            f'<form class="inline" method="post" action="/logout"><input type="hidden" name="csrf" value="{e(s["csrf"])}">'
            f'<button class="linkbtn" type="submit">Sign out</button></form>')


def login_page(msg="", ok=False, nxt="/"):
    ready = AUTH.ready()
    btn = (f'<a class="btn" href="/auth/start?next={urllib.parse.quote(nxt)}">Sign in with Microsoft</a>' if ready else
           '<p class="muted">Sign-in is not set up yet. On the VM run <code>users.py setup</code>, or use an emergency link.</p>')
    note_html = f'<div class="msg {"ok" if ok else "bad"}">{e(msg)}</div>' if msg else ""
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>Sign in · m365tool</title>
<meta name="viewport" content="width=device-width,initial-scale=1">{ICON_LINKS}<style>{CSS}</style></head><body>
{IC.sprite()}<main class="loginbox"><div class="card">{icon("app", "ilogo")}<h1>m365tool</h1>
<p>Sign in with your Microsoft work account. Microsoft asks for MFA; m365tool never sees your password.</p>
{note_html}{btn}<p class="muted small">Sessions end after 30 minutes without use, and after 12 hours in all.</p></div></main></body></html>"""


def tile(k, v, s="", href=None):
    inner = f'<div class="k">{e(k)}</div><div class="v">{e(v)}</div><div class="s">{s}</div>'
    return f'<a class="tile" href="{e(href)}">{inner}</a>' if href else f'<div class="tile">{inner}</div>'


TIME_CELL = re.compile(r"(<a [^>]*>)?\d{4}-\d\d-\d\d \d{1,2}(:\d\d){0,2} [AP]M(</a>)?")


def table(cols, rows, empty="Nothing to show.", sort=None):
    """A list. Clicking a column heading sorts it: in the browser (nav.js) when every row is on the page. A list shown in
    pages passes sort=(link(column, direction), column now, True when descending, columns that can be sorted), and its
    headings ask the server, so the whole list is sorted and not just this page."""
    if not rows:
        return f'<div class="card muted">{e(empty)}</div>'

    def heading(i, c):
        t = e(c.rstrip("#"))
        if not sort or not t or i not in sort[3]:
            return t
        link, now, desc, _ = sort
        nxt = "asc" if i == now and desc else "desc" if i == now else "desc" if c.endswith("#") or t in NEWEST_FIRST else "asc"
        arrow = f' <span class="dir">{"▼" if desc else "▲"}</span>' if i == now else ""
        return f'<a class="sorth" href="{e(link(i, nxt))}" title="Sort the whole list by this column">{t}{arrow}</a>'
    head = "".join(f'<th class="{"n" if c.endswith("#") else ""}">{heading(i, c)}</th>' for i, c in enumerate(cols))
    body = "".join("<tr>" + "".join(f'<td class="{"n" if cols[i].endswith("#") else "t" if TIME_CELL.fullmatch(str(v)) else ""}">{v}</td>'
                                    for i, v in enumerate(r)) + "</tr>" for r in rows)
    return f'<div class="tw{" srv" if sort else ""}"><table><tr>{head}</tr>{body}</table></div>'


NEWEST_FIRST = {"Time", "Received", "Quarantined", "Last sign-in"}


def order_by(params, n, default=(0, True)):
    """(column, descending) from ?sort=3&dir=asc, or the list's own order."""
    s = params.get("sort") or ""
    if not re.fullmatch(r"\d{1,2}", s) or int(s) >= n:
        return default
    return int(s), params.get("dir") == "desc"


def sort_sql(exprs, col, desc, then):
    """ORDER BY for one of our own column expressions; blanks last either way. `exprs` never comes from the address."""
    x = exprs[col]
    d = "DESC" if desc else "ASC"
    if col == 0:                       # the time column, always filled in and indexed
        return f"{x} {d}, {then}" if x != then.split(" ")[0] else f"{x} {d}"
    return f"({x} IS NULL OR {x}=''), {x} COLLATE NOCASE {d}, {then}"


def barlist(rows, link):
    """rows: [(label, count)] -> table with inline bars; link(label) gives the drill-down URL."""
    if not rows:
        return '<div class="card muted">Nothing to show.</div>'
    top = max(n for _, n in rows) or 1
    return table(["Item", "Count#", ""], [(a(link(l), l if l not in (None, "") else "(blank)"), f"{n:,}",
                                           f'<div class="bar" style="width:{max(2, 220 * n // top)}px"></div>')
                                          for l, n in rows])


FIXED_COLORS = {"Success": "#0e9f6e", "Failure": "#d92d20"}


def color(j, k):
    return FIXED_COLORS.get(k) or PALETTE[j % len(PALETTE)]


def nice_max(n):
    """Smallest axis top of the form 4 x (1, 2, 2.5 or 5 x 10^k) that fits n, so the gridlines get round labels."""
    for mag in range(0, 10):
        for step in (1, 2, 2.5, 5):
            v = step * 10 ** mag
            if v * 4 >= n and v == int(v):
                return int(v * 4)
    return n


def stacked_days(series_by_day, keys, days, height=170, link=None):
    """series_by_day: {day: {key: n}} -> stacked bar SVG, one bar per day, plus legend."""
    W, H, pad, lw, top = 760, height, 28, 44, 10
    tot = [sum(series_by_day.get(d, {}).values()) for d in days]
    mx = nice_max(max(tot + [1]))
    bw = (W - lw - 10) / max(1, len(days))
    svg = [f'<svg viewBox="0 -{top} {W} {H + pad + top}" width="100%" role="img">']
    for i in range(5):
        y = H - H * i / 4
        svg.append(f'<line x1="{lw}" x2="{W}" y1="{y:.1f}" y2="{y:.1f}" stroke="#eef0f3"/>'
                   f'<text x="{lw - 6}" y="{y + 4:.1f}" font-size="10" text-anchor="end" fill="#98a2b3">{int(mx * i / 4):,}</text>')
    for i, d in enumerate(days):
        x, y0 = lw + i * bw + bw * 0.15, H
        for j, k in enumerate(keys):
            n = series_by_day.get(d, {}).get(k, 0)
            if not n:
                continue
            h = H * n / mx
            rect = (f'<rect x="{x:.1f}" y="{y0 - h:.1f}" width="{bw * 0.7:.1f}" height="{h:.1f}" '
                    f'fill="{color(j, k)}"><title>{e(d)} {e(k)}: {n:,}</title></rect>')
            svg.append(f'<a href="{e(link(d, k))}">{rect}</a>' if link else rect)
            y0 -= h
        svg.append(f'<text x="{x + bw * 0.35:.1f}" y="{H + 16}" font-size="10" text-anchor="middle" fill="#667085">{e(d[5:])}</text>')
    svg.append("</svg>")
    legend = "".join(f'<span><i style="background:{color(j, k)}"></i>{e(k)}</span>' for j, k in enumerate(keys))
    return f'<div class="legend">{legend}</div>' + "".join(svg)


def last_days(n=8):
    today = local_today()
    return [(today - dt.timedelta(days=i)).isoformat() for i in range(n - 1, -1, -1)]


def pager(base, params, pg, n):
    pages = (n + PAGE - 1) // PAGE
    if pages <= 1:
        return ""
    out = [f'<span class="muted">Page {pg} of {pages} · {n:,} rows</span>']
    if pg > 1:
        out.append(a(url(base, **params, page=pg - 1), "‹ Previous"))
    if pg < pages:
        out.append(a(url(base, **params, page=pg + 1), "Next ›"))
    return '<div class="pager">' + " ".join(out) + "</div>"


def tenant_name(tid):
    return q1("SELECT name FROM tenants WHERE tenant_id=?", tid) or tid


def tabs(tid, on):
    items = [("", "Overview", "overview"), ("/findings", "Findings", "findings"), ("/users", "Users", "users"),
             ("/signins", "Sign-ins", "signins"), ("/activity", "Activity", "activity"), ("/roles", "Admin roles", "roles"),
             ("/ca", "Conditional Access", "ca"), ("/licenses", "Licenses", "licenses"), ("/score", "Secure Score", "score"),
             ("/search", "Search history", "history"), ("/reports", "Reports", "reports"), ("/mail-search", "Find email", "search"), ("/mail-gateway", "Email gateway", "gateway")]
    return '<nav class="tabs">' + "".join(
        f'<a class="{"on" if k == on else ""}" href="/t/{e(tid)}{k}">{icon(i)}{e(v)}</a>' for k, v, i in items) + "</nav>"


def tcrumbs(tid, *more):
    return [("/", "All tenants"), (f"/t/{tid}", tenant_name(tid))] + list(more)


# ---------------------------------------------------------------- pages
def p_fleet(_):
    rows = []
    tenants = q("SELECT * FROM tenants ORDER BY name")
    tot_users = tot_find = tot_crit = 0
    for t in tenants:
        tid = t["tenant_id"]
        p = posture(tid)
        f = findings(tid)
        act = user_filter(p, "active")
        mfa_ok = len([u for u in act if u["_mfa_ok"]])
        sc = p["score"]
        fails = q1("SELECT COUNT(*) FROM signins WHERE tenant_id=? AND created>=? AND error_code<>0", tid,
                   (utcnow() - dt.timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%S"))
        ev24 = q1("SELECT COUNT(*) FROM events WHERE tenant_id=? AND creation_time>=?", tid,
                  (utcnow() - dt.timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%S"))
        last = q1("SELECT MAX(finished) FROM runs WHERE tenant_id=?", tid)
        worst = f[0]["sev"] if f else None
        sevs = collections.Counter(x["sev"] for x in f)
        tot_users += len(act)
        tot_find += len(f)
        tot_crit += sevs["Critical"] + sevs["High"]
        rows.append((
            f'<span class="sev {worst or "okb"}">{e(worst or "OK")}</span>',
            a(f"/t/{tid}", t["name"] or tid),
            f"{len(act):,}",
            a(url(f"/t/{tid}/users", f="nomfa"), f"{pct(mfa_ok, len(act))}%" if p["mfa_known"] else "unknown"),
            a(f"/t/{tid}/score", f"{pct(sc['currentScore'], sc['maxScore'])}%" if sc else "—"),
            a(f"/t/{tid}/ca", str(len([x for x in p['ca'] if x.get('state') == 'enabled']))),
            a(url(f"/t/{tid}/signins", status="fail", hours=24), f"{fails:,}"),
            a(f"/t/{tid}/activity", f"{ev24:,}"),
            a(f"/t/{tid}/findings", " · ".join(f"{sevs[s]} {s}" for s in SEV_ORDER if sevs[s]) or "none"),
            e(ago(last))))
    one = tenants[0]["tenant_id"] if len(tenants) == 1 else None
    body = '<div class="tiles">' + tile("Tenants", len(tenants), "", f"/t/{one}" if one else None) + \
        tile("Active licensed users", f"{tot_users:,}", "", url(f"/t/{one}/users", f="active") if one else None) + \
        tile("Open findings", tot_find, "", "/findings") + tile("Critical + high", tot_crit, "", url("/findings", sev="high")) + \
        "</div><h2>Tenants</h2>" + \
        table(["Status", "Tenant", "Users#", "MFA registered#", "Secure Score#", "CA enforced#",
               "Failed sign-ins 24h#", "Audit events 24h#", "Findings", "Last collected"], rows,
              "No tenants yet. Connect one under Settings > Tenants; it appears here after its first collection.")
    return page("All tenants", [("/", "All tenants")], body, "Every connected tenant. Click a tenant or any number to drill in.")


def p_all_findings(params):
    high = params.get("sev") == "high"
    rows = []
    for t in q("SELECT * FROM tenants ORDER BY name"):
        for x in findings(t["tenant_id"]):
            if high and x["sev"] not in ("Critical", "High"):
                continue
            rows.append((SEV_ORDER[x["sev"]], (f'<a href="{e(url("/findings", sev="high"))}"><span class="sev {x["sev"]}">{x["sev"]}</span></a>',
                         a(f'/t/{t["tenant_id"]}', t["name"]), a(f'/t/{t["tenant_id"]}/finding/{x["key"]}', x["title"]), e(x["detail"]))))
    rows.sort(key=lambda r: r[0])
    pills = (f'<a class="pill {"" if high else "on"}" href="/findings">All</a>'
             f'<a class="pill {"on" if high else ""}" href="{e(url("/findings", sev="high"))}">Critical and high only</a>')
    return page("All findings", [("/", "All tenants"), (None, "All findings")],
                pills + table(["Severity", "Tenant", "Finding", "Why it matters"], [r[1] for r in rows], "No findings."),
                "Every tenant's findings in one list, worst first.")


def p_tenant(tid):
    p = posture(tid)
    f = findings(tid)
    act = user_filter(p, "active")
    nomfa = user_filter(p, "nomfa")
    admins = user_filter(p, "admins")
    sc = p["score"]
    since24 = (utcnow() - dt.timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%S")
    fails = q1("SELECT COUNT(*) FROM signins WHERE tenant_id=? AND created>=? AND error_code<>0", tid, since24)
    sis = q1("SELECT COUNT(*) FROM signins WHERE tenant_id=? AND created>=?", tid, since24)
    ev24 = q1("SELECT COUNT(*) FROM events WHERE tenant_id=? AND creation_time>=?", tid, since24)
    T = f"/t/{tid}"
    tl = '<div class="tiles">' + \
        tile("Active licensed users", f"{len(act):,}", f"{len(p['users'])} accounts in total", url(f"{T}/users", f="active")) + \
        tile("MFA registered", f"{pct(len(act) - len(nomfa), len(act))}%" if p["mfa_known"] else "—", f"{len(nomfa)} without MFA" if p["mfa_known"] else "needs Entra ID P1", url(f"{T}/users", f="nomfa")) + \
        tile("Admin accounts", len(admins), f"{len(user_filter(p, 'admins_nomfa'))} without MFA", url(f"{T}/users", f="admins")) + \
        tile("Secure Score", f"{pct(sc['currentScore'], sc['maxScore'])}%" if sc else "—",
             f"{sc['currentScore']:.0f} of {sc['maxScore']:.0f}" if sc else "", f"{T}/score") + \
        tile("CA policies enforced", len([x for x in p["ca"] if x.get("state") == "enabled"]), f"{len(p['ca'])} in total", f"{T}/ca") + \
        tile("Sign-ins 24h", f"{sis:,}", f"{fails:,} failed", url(f"{T}/signins", hours=24)) + \
        tile("Audit events 24h", f"{ev24:,}", "all workloads", f"{T}/activity") + \
        tile("Findings", len(f), " · ".join(f"{n} {s}" for s, n in collections.Counter(x["sev"] for x in f).items()), f"{T}/findings") + \
        "</div>"
    days = last_days()
    by = collections.defaultdict(dict)
    wls = [r["workload"] for r in q("SELECT workload, COUNT(*) n FROM events WHERE tenant_id=? GROUP BY 1 ORDER BY 2 DESC", tid)]
    for r in q("SELECT local_day(creation_time) d, workload, COUNT(*) n FROM events WHERE tenant_id=? AND creation_time>=? GROUP BY 1,2",
               tid, day_range(days[0])[0]):
        by[r["d"]][r["workload"]] = r["n"]
    sby = collections.defaultdict(dict)
    for r in q("SELECT local_day(created) d, CASE WHEN error_code=0 THEN 'Success' ELSE 'Failure' END k, COUNT(*) n "
               "FROM signins WHERE tenant_id=? AND created>=? GROUP BY 1,2", tid, day_range(days[0])[0]):
        sby[r["d"]][r["k"]] = r["n"]
    ftable = table(["Severity", "Finding"], [(f'<span class="sev {x["sev"]}">{x["sev"]}</span>',
                                             a(f"{T}/finding/{x['key']}", x["title"]) + f'<div class="muted">{e(x["detail"])}</div>')
                                            for x in f[:6]], "No findings.")
    body = tabs(tid, "") + tl + '<h2>Top findings</h2>' + ftable + \
        (f'<p>{a(f"{T}/findings", f"All {len(f)} findings ›")}</p>' if len(f) > 6 else "") + \
        '<div class="grid2"><div class="card"><b>Audit events per day, by workload</b>' + \
        stacked_days(by, wls, days, link=lambda d, k: url(f"{T}/events", workload=k, day=d)) + \
        '</div><div class="card"><b>Sign-ins per day</b>' + \
        stacked_days(sby, ["Success", "Failure"], days, link=lambda d, k: url(f"{T}/signins", day=d, status="ok" if k == "Success" else "fail")) + \
        "</div></div>"
    return page(tenant_name(tid), tcrumbs(tid)[:-1] + [(None, tenant_name(tid))], body,
                f"Tenant ID {e(tid)} · posture snapshot {ago(snap(tid, 'users')[1])}")


def p_findings(tid):
    f = findings(tid)
    rows = [(f'<span class="sev {x["sev"]}">{x["sev"]}</span>', a(f"/t/{tid}/finding/{x['key']}", x["title"]), e(x["detail"]),
             a(x["link"], "Evidence ›")) for x in f]
    return page("Findings", tcrumbs(tid, (None, "Findings")),
                tabs(tid, "/findings") + table(["Severity", "Finding", "Why it matters", ""], rows, "No findings."),
                "Rule checks over the latest posture snapshot, sign-ins and audit log. Each links to the evidence.")


AI_SENDS = ('What is sent is masked customer data: times, countries, counts, admin roles, licenses, MFA methods and security settings stay '
            'readable. People, addresses, domains, IP addresses, IDs, and names the customer chose (policies, rules, files, groups, apps) '
            'are replaced with placeholders first.')


def ai_block(tid, key):
    import analyst
    c = analyst.conf()
    r = analyst.latest(con(), tid, key)
    T = f"/t/{tid}"
    prev = a(f"{T}/finding/{key}/ai-preview", "See exactly what would be sent ›")
    if not r and not ai_allowed(tid):
        return (f'<div class="card"><b>AI analysis</b><p class="muted">Off for this tenant, so nothing about it is sent. An admin can turn it on '
                f'under Settings &gt; Tenants if the customer agrees.</p><p>{prev}</p></div>')
    if not r:
        if c.get("AI_ENABLED") != "1":
            return (f'<div class="card"><b>AI analysis</b><p class="muted">Not switched on yet. It needs a Claude API key in '
                    f'config/ai.env and AI_ENABLED=1. ' + AI_SENDS + f'</p><p>{prev}</p></div>')
        return f'<div class="card"><b>AI analysis</b><p class="muted">No analysis yet. One is made when this finding raises an alert at or above {e(c.get("AI_MIN_SEVERITY"))}.</p><p>{prev}</p></div>'
    sent = a(f"{T}/finding/{key}/ai-sent", "What was sent ›")
    if r["status"] != "ok":
        return f'<div class="card"><b>AI analysis</b><p>Failed {ago(r["created"])}: {e(r["error"])}</p><p>{sent}</p></div>'
    old = '"last 7 days, UTC"' in (r.get("sent") or "")      # written before times could be converted (Dec 30, 2026)
    x = r["result"] if old else localize(r["result"])
    acts = "".join(f'<tr><td>{i}</td><td><b>{e(s["step"])}</b><div class="muted">{e(s["why"])}</div></td><td>{e(s["where"])}</td>'
                   f'<td>{e(s["user_impact"])}</td><td>{e(s["urgency"])}</td></tr>' for i, s in enumerate(x["actions"], 1))
    lst = lambda xs: "<ul>" + "".join(f"<li>{e(v)}</li>" for v in xs) + "</ul>" if xs else '<p class="muted">None.</p>'
    return (f'<div class="card"><b>AI analysis</b> <span class="sev {e(x["severity"])}">{e(x["severity"])}</span> '
            f'<span class="pill">{e(x["assessment"])}</span><span class="pill">Confidence: {e(x["confidence"])}</span>'
            f'<h2 style="margin-top:10px">{e(x["headline"])}</h2><p>{e(x["explanation"])}</p>'
            f'<h2>Check first</h2>{lst(x["check_first"])}<h2>What to do</h2>'
            f'<div class="tw"><table><tr><th>#</th><th>Step</th><th>Where</th><th>Effect on users</th><th>When</th></tr>{acts}</table></div>'
            f'<h2>Evidence it relied on</h2>{lst(x["evidence"])}'
            f'<p class="muted">{e(r["model"])} · {ago(r["created"])} · {r["input_tokens"]} in / {r["output_tokens"]} out tokens · '
            f'${r["cost_usd"]:.4f} · {sent}{" · Times in this older analysis are UTC." if old else ""}</p></div>')


def p_finding(tid, key):
    f = next((x for x in findings(tid) if x["key"] == key), None)
    if not f:
        return None
    T = f"/t/{tid}"
    body = (f'<div class="card"><span class="sev {f["sev"]}">{f["sev"]}</span> <b>{e(f["title"])}</b>'
            f'<p>{e(f["detail"])}</p><p>{a(f["link"], "Evidence ›")}</p></div>' + ai_block(tid, key))
    return page(f["title"], tcrumbs(tid, (f"{T}/findings", "Findings"), (None, f["title"])), body)


def p_ai_text(tid, key, which):
    import analyst
    T = f"/t/{tid}"
    f = next((x for x in findings(tid) if x["key"] == key), None)
    title = f["title"] if f else key
    if which == "sent":
        r = analyst.latest(con(), tid, key)
        if not r:
            return None
        text, sub = r["sent"], f"The exact text sent to {e(r['model'])} {ago(r['created'])}. Placeholders only. Times in it are UTC."
    else:
        if not f:
            return None
        _, text, _ = analyst.compose(con(), tid, key, bind=False)
        sub = "What would be sent if this finding were analyzed now. Nothing has been sent. Times in it are UTC."
    return page("AI input", tcrumbs(tid, (f"{T}/findings", "Findings"), (f"{T}/finding/{key}", title), (None, "AI input")),
                f"<pre>{e(text)}</pre>", sub)


import csv, io
import reports as RP


def cell(c):
    if isinstance(c, tuple):
        t, h = c
        return a(h, t) if h and t not in (None, "") else e(t if t not in (None, "") else "—")
    return e(c if c not in (None, "") else "—")


def wpills(base, keep, w):
    return "".join(f'<a class="pill {"on" if w == k else ""}" href="{e(url(base, **{**keep, "w": k}))}">'
                   f'{"All time" if k == "all" else f"Last {k} day" + ("" if k == "1" else "s")}</a>' for k in RP.WINDOWS)


def p_reports(tid, params):
    w = params.get("w") if params.get("w") in RP.WINDOWS else RP.DEFAULT_WINDOW
    T = f"/t/{tid}"
    qq = lambda sql, *a_: q(sql, *a_)
    find = (params.get("find") or "").strip()[:80]
    cats = dict(RP.CATEGORIES)
    cat = params.get("cat") if params.get("cat") in cats else RP.CATEGORIES[0][0]
    per = collections.Counter(r["cat"] for r in RP.R)
    strip = '<nav class="tabs cattabs">' + "".join(
        f'<a class="{"on" if c == cat and not find else ""}" href="{e(url(f"{T}/reports", cat=c, w=w))}">'
        f'{icon(IC.CATEGORY_ICON.get(c, "reports"))}{e(t)} <span class="muted">{per[c]}</span></a>' for c, t in RP.CATEGORIES) + "</nav>"
    box = (f'<form class="rfind" method="get" action="{e(T)}/reports"><input type="hidden" name="w" value="{e(w)}">'
           f'<input type="search" name="find" value="{e(find)}" placeholder="Find a report in every tab, e.g. forward, delete, admin">'
           f'<button class="btn" type="submit">Find</button>'
           + (f' {a(url(f"{T}/reports", cat=cat, w=w), "Clear")}' if find else "") + "</form>")
    if find:
        words = find.lower().split()
        shown = [r for r in RP.R if all(x in (r["title"] + " " + r["desc"] + " " + cats[r["cat"]]).lower() for x in words)]
        head = f"<h2>{len(shown)} report(s) matching “{e(find)}”</h2>"
    else:
        shown = [r for r in RP.R if r["cat"] == cat]
        head = f"<h2>{e(cats[cat])}</h2>"
    rows = []
    for r in shown:
        link = url(f"{T}/report/{r['id']}", w=w)
        try:
            n = RP.count(tid, r["id"], qq, w)
        except Exception as ex:
            n = f"error: {ex}"
        row = [a(link, r["title"]), e(r["desc"])]
        if find:
            row.append(a(url(f"{T}/reports", cat=r["cat"], w=w), cats[r["cat"]]))
        rows.append(tuple(row + [a(link, f"{n:,}" if isinstance(n, int) else n), a(url(link, format="csv"), "CSV")]))
    cols = ["Report", "What it shows"] + (["Tab"] if find else []) + ["Rows#", ""]
    keep = {"cat": cat, "find": find or None}
    body = tabs(tid, "/reports") + f'<div>{wpills(f"{T}/reports", keep, w)}</div>' + box + strip + head + \
        table(cols, rows, "No report matches. Try a shorter word.")
    return page("Reports", tcrumbs(tid, (None, "Reports")), body,
                f"{len(RP.R)} reports in {len(RP.CATEGORIES)} tabs. Time window applies to sign-in, audit and mail flow reports; "
                "directory reports show the latest snapshot. Audit data is kept from the day collection started.")


def p_report(tid, rid, params):
    if rid not in RP.BY_ID:
        return None
    r = RP.BY_ID[rid]
    T = f"/t/{tid}"
    w = params.get("w") if params.get("w") in RP.WINDOWS else RP.DEFAULT_WINDOW
    qq = lambda sql, *a_: q(sql, *a_)
    if params.get("format") == "csv":
        sc, sd = order_by(params, 40, (None, False))
        cols, rows, _ = RP.run(tid, rid, qq, w, sort=sc, desc=sd)
        buf = io.StringIO()
        wr = csv.writer(buf)
        wr.writerow(cols)
        for row in rows:
            wr.writerow([c[0] if isinstance(c, tuple) else c for c in row])
        return ("csv", f"{rid}-{w}.csv", buf.getvalue())
    pg = int(params["page"]) if str(params.get("page", "")).isdigit() and int(params["page"]) > 0 else 1
    sc, sd = order_by(params, 40, (None, False))
    cols, rows, total = RP.run(tid, rid, qq, w, limit=PAGE, offset=(pg - 1) * PAGE, sort=sc, desc=sd)
    base = f"{T}/report/{rid}"
    srt = {"sort": sc, "dir": ("desc" if sd else "asc") if sc is not None else None}
    keep = {"w": w, **srt}
    cat = dict(RP.CATEGORIES)[r["cat"]]
    top = (f'<div>{wpills(base, {}, w)}</div>' if RP.is_timed(r) else "") + \
        f'<p>{total:,} row(s) · {a(url(base, **keep, format="csv"), "Download CSV")}</p>'
    body = tabs(tid, "/reports") + (SR.ask_card(params) if params.get("ask") else "") + top + pager(base, keep, pg, total) + \
        table(cols, [tuple(cell(c) for c in row) for row in rows], "Nothing in this report for the selected window.",
              sort=(lambda i, d: url(base, w=w, sort=i, dir=d), sc, sd, range(len(cols))) if total > PAGE else None) + \
        pager(base, keep, pg, total)
    return page(r["title"], tcrumbs(tid, (url(f"{T}/reports", w=w), "Reports"), (url(f"{T}/reports", cat=r["cat"], w=w), cat),
                                    (None, r["title"])), body, e(r["desc"]))


def p_fleet_reports(params):
    ts = q("SELECT tenant_id, name FROM tenants ORDER BY name")
    rows = [(a(f"/t/{t['tenant_id']}/reports", t["name"]), a(f"/t/{t['tenant_id']}/reports", f"{len(RP.R)} reports ›")) for t in ts]
    return page("Reports", [("/", "All tenants"), (None, "Reports")], table(["Tenant", ""], rows),
                "Pick a tenant. Cross-tenant reports come next.")


def p_users(tid, params):
    p = posture(tid)
    f = params.get("f", "active")
    us = sorted(user_filter(p, f), key=lambda u: (u.get("displayName") or "").lower())
    pills = "".join(f'<a class="pill {"on" if k == f else ""}" href="{e(url(f"/t/{tid}/users", f=k))}">{e(v)} '
                    f'({len(user_filter(p, k))})</a>' for k, v in USER_FILTERS)
    rows = [(a(f"/t/{tid}/user/{u['id']}", u.get("displayName") or u.get("userPrincipalName")),
             e(u.get("userPrincipalName")),
             a(f"/t/{tid}/user/{u['id']}", "Yes") if u["_mfa_ok"] else "Unknown" if u["_mfa_ok"] is None else
             f'<a href="{e(url(f"/t/{tid}/users", f="nomfa"))}"><span class="sev High">No</span></a>',
             ", ".join(a(url(f"/t/{tid}/role", name=r), r) for r in u["_roles"]) or '<span class="muted">—</span>',
             ", ".join(a(f"/t/{tid}/license/{l['skuId']}", k) for l, k in zip(u.get("assignedLicenses", []), u["_skus"]))
             or a(url(f"/t/{tid}/users", f="unlicensed"), "none"),
             a(url(f"/t/{tid}/users", f="all" if u.get("accountEnabled") else "disabled"),
               "Enabled" if u.get("accountEnabled") else "Disabled"),
             a(url(f"/t/{tid}/users", f="guests" if u.get("userType") == "Guest" else "all"), u.get("userType")),
             a(url(f"/t/{tid}/signins", user=u.get("userPrincipalName")), (show(u["_last"]) or "never"))
             ) for u in us]
    label = dict(USER_FILTERS).get(f, "All")
    return page(f"Users: {label}", tcrumbs(tid, (f"/t/{tid}/users", "Users"), (None, label)),
                tabs(tid, "/users") + pills + table(["Name", "Sign-in name", "MFA", "Admin roles", "Licenses",
                                                      "State", "Type", "Last sign-in"], rows))


def p_user(tid, uid):
    p = posture(tid)
    u = next((x for x in p["users"] if x["id"] == uid), None)
    if not u:
        return None
    upn = u.get("userPrincipalName") or ""
    m = u["_mfa"]
    kv = [("Sign-in name", e(upn)), ("Display name", e(u.get("displayName"))), ("Job title", e(u.get("jobTitle"))),
          ("Department", e(u.get("department"))), ("Type", e(u.get("userType"))),
          ("State", "Enabled" if u.get("accountEnabled") else "Disabled"), ("Created", when(u.get("createdDateTime"))),
          ("Last successful sign-in", a(url(f"/t/{tid}/signins", user=upn), (show(u["_last"]) or "never"))),
          ("MFA registered", a(url(f"/t/{tid}/users", f="active"), "Yes") if u["_mfa_ok"] else "Unknown" if u["_mfa_ok"] is None else
           f'<a href="{e(url(f"/t/{tid}/users", f="nomfa"))}"><span class="sev High">No</span></a>'),
          ("Methods registered", e(", ".join(m.get("methodsRegistered") or [])) or "none"),
          ("Default MFA method", e(m.get("defaultMfaMethod"))),
          ("Passwordless capable", "Yes" if m.get("isPasswordlessCapable") else "No"),
          ("Admin roles", ", ".join(a(url(f"/t/{tid}/role", name=r), r) for r in u["_roles"]) or "none"),
          ("Licenses", ", ".join(a(f"/t/{tid}/license/{l['skuId']}", s) for l, s in zip(u.get("assignedLicenses", []), u["_skus"])) or "none")]
    si = q("SELECT * FROM signins WHERE tenant_id=? AND (user_id=? OR upn=? COLLATE NOCASE) ORDER BY created DESC LIMIT 25",
           tid, uid, upn)
    ev = q("SELECT id, creation_time, workload, operation, client_ip, result_status FROM events WHERE tenant_id=? "
           "AND user_id=? COLLATE NOCASE ORDER BY creation_time DESC LIMIT 25", tid, upn)
    evn = q1("SELECT COUNT(*) FROM events WHERE tenant_id=? AND user_id=? COLLATE NOCASE", tid, upn)
    sin = q1("SELECT COUNT(*) FROM signins WHERE tenant_id=? AND (user_id=? OR upn=? COLLATE NOCASE)", tid, uid, upn)
    ops = [(r["operation"], r["n"]) for r in q("SELECT operation, COUNT(*) n FROM events WHERE tenant_id=? AND user_id=? "
                                               "COLLATE NOCASE GROUP BY 1 ORDER BY 2 DESC LIMIT 12", tid, upn)]
    body = tabs(tid, "/users") + '<div class="grid2"><div>' + table(["Field", "Value"], kv).replace("<table>", '<table class="kv">') + \
        f'</div><div><b>What this user did (7 days)</b>' + barlist(ops, lambda o: url(f"/t/{tid}/events", user=upn, op=o)) + \
        "</div></div>" + \
        f'<h2>Recent sign-ins ({sin:,}) · {a(url(f"/t/{tid}/signins", user=upn), "all ›")}</h2>' + signin_table(tid, si) + \
        f'<h2>Recent audit events ({evn:,}) · {a(url(f"/t/{tid}/events", user=upn), "all ›")}</h2>' + event_table(tid, ev)
    return page(u.get("displayName") or upn, tcrumbs(tid, (f"/t/{tid}/users", "Users"), (None, u.get("displayName") or upn)), body)


SIGNIN_COLS = ["created", "upn", "app", "client_app", "country||' '||city", "ip", "CASE error_code WHEN 0 THEN 'Success' ELSE 'Failed '||failure_reason END",
               "ca_status"]
EVENT_COLS = ["creation_time", "workload", "operation", "user_id", "client_ip", "result_status"]


def signin_table(tid, rows, sort=None):
    return table(["Time", "User", "App", "Client", "Location", "IP", "Result", "CA"], [
        (a(f"/t/{tid}/signin/{r['id']}", show(r["created"])),
         a(url(f"/t/{tid}/signins", user=r["upn"]), r["upn"]), a(url(f"/t/{tid}/signins", app=r["app"]), r["app"]),
         a(url(f"/t/{tid}/signins", client=r["client_app"]), r["client_app"]) +
         ("" if (r["client_app"] or "") in MODERN_CLIENTS else
          f' <a href="{e(url(f"/t/{tid}/signins", legacy=1))}"><span class="sev Medium">legacy</span></a>'),
         a(url(f"/t/{tid}/signins", country=r["country"]), ", ".join(x for x in (r["city"], r["country"]) if x)) if r["country"] else "—",
         a(url(f"/t/{tid}/signins", ip=r["ip"]), r["ip"]),
         a(url(f"/t/{tid}/signins", status="ok"), "Success") if r["error_code"] == 0 else
         f'<a href="{e(url(f"/t/{tid}/signins", status="fail", user=r["upn"]))}"><span class="sev High">Failed</span></a> '
         f'<span class="muted">{e(r["failure_reason"])}</span>',
         a(f"/t/{tid}/signin/{r['id']}", r["ca_status"])) for r in rows], "No sign-ins.", sort)


def p_signins(tid, params):
    where, args = ["tenant_id=?"], [tid]
    hours = params.get("hours")
    if hours and hours.isdigit():
        where.append("created>=?")
        args.append((utcnow() - dt.timedelta(hours=int(hours))).strftime("%Y-%m-%dT%H:%M:%S"))
    for k, col in (("user", "upn"), ("app", "app"), ("country", "country"), ("client", "client_app"), ("ip", "ip")):
        if params.get(k):
            where.append(f"{col}=? COLLATE NOCASE")
            args.append(params[k])
    if params.get("day"):
        where.append("created>=? AND created<?")
        args += day_range(params["day"])
    if params.get("notcountry"):
        where.append("country<>? AND country<>''")
        args.append(params["notcountry"])
    if params.get("status") == "fail":
        where.append("error_code<>0")
    elif params.get("status") == "ok":
        where.append("error_code=0")
    if params.get("legacy"):
        where.append("client_app NOT IN ('Browser','Mobile Apps and Desktop clients','')")
    w = " AND ".join(where)
    n = q1(f"SELECT COUNT(*) FROM signins WHERE {w}", *args)
    pg = max(1, int(params.get("page", "1") or 1)) if str(params.get("page", "1")).isdigit() else 1
    sc, sd = order_by(params, len(SIGNIN_COLS))
    rows = q(f"SELECT * FROM signins WHERE {w} ORDER BY {sort_sql(SIGNIN_COLS, sc, sd, 'created DESC')} LIMIT ? OFFSET ?", *args, PAGE, (pg - 1) * PAGE)
    base = f"/t/{tid}/signins"
    keep = {k: v for k, v in params.items() if k not in ("page", "sort", "dir")}
    ordered = {**keep, "sort": params.get("sort"), "dir": params.get("dir")}
    srt = (lambda i, d: url(base, **{**keep, "sort": i, "dir": d}), sc, sd, range(len(SIGNIN_COLS))) if n > PAGE else None

    def grp(col, key, lim=10):
        return [(r["k"], r["n"]) for r in q(f"SELECT {col} k, COUNT(*) n FROM signins WHERE {w} GROUP BY 1 ORDER BY 2 DESC LIMIT {lim}", *args)]

    def link(key):
        return lambda v: url(base, **{**keep, key: v})
    fails = q1(f"SELECT COUNT(*) FROM signins WHERE {w} AND error_code<>0", *args)
    users = q1(f"SELECT COUNT(DISTINCT upn) FROM signins WHERE {w}", *args)
    days = last_days()
    sby = collections.defaultdict(dict)
    for r in q(f"SELECT local_day(created) d, CASE WHEN error_code=0 THEN 'Success' ELSE 'Failure' END k, COUNT(*) n "
               f"FROM signins WHERE {w} GROUP BY 1,2", *args):
        sby[r["d"]][r["k"]] = r["n"]
    active = " · ".join(f"{e(k)} = {e(v)} ({a(url(base, **{x: y for x, y in keep.items() if x != k}), 'remove')})"
                        for k, v in keep.items())
    st = params.get("status")
    pills = "".join(f'<a class="pill {"on" if st == k else ""}" href="{e(url(base, **{**keep, "status": k}))}">{v}</a>'
                    for k, v in (("", "All"), ("ok", "Successful"), ("fail", "Failed")))
    body = tabs(tid, "/signins") + pills + (f'<div class="card">Filters: {active}</div>' if active else "") + \
        '<div class="tiles">' + tile("Sign-ins", f"{n:,}") + tile("Failed", f"{fails:,}", "", url(base, **{**keep, "status": "fail"})) + \
        tile("Users", f"{users:,}") + "</div>" + \
        '<div class="card"><b>Per day</b>' + stacked_days(sby, ["Success", "Failure"], days, link=lambda d, k: url(
            base, **{**keep, "day": d, "status": "ok" if k == "Success" else "fail"})) + "</div>" + \
        '<div class="grid2"><div><h2>By user</h2>' + barlist(grp("upn", "user"), link("user")) + \
        '</div><div><h2>By country</h2>' + barlist(grp("country", "country"), link("country")) + \
        '</div><div><h2>By app</h2>' + barlist(grp("app", "app"), link("app")) + \
        '</div><div><h2>By client type</h2>' + barlist(grp("client_app", "client"), link("client")) + \
        '</div><div><h2>Failure reasons</h2>' + barlist([(r["k"], r["n"]) for r in q(
            f"SELECT failure_reason k, COUNT(*) n FROM signins WHERE {w} AND error_code<>0 GROUP BY 1 ORDER BY 2 DESC LIMIT 10", *args)],
            lambda v: url(base, **{**keep, "status": "fail"})) + \
        '</div><div><h2>By IP address</h2>' + barlist(grp("ip", "ip"), link("ip")) + "</div></div>" + \
        "<h2>Sign-ins</h2>" + pager(base, ordered, pg, n) + signin_table(tid, rows, srt) + pager(base, ordered, pg, n)
    return page("Sign-ins", tcrumbs(tid, (base, "Sign-ins")) + ([(None, "Filtered")] if keep else []), body,
                "Interactive sign-ins from Entra ID, last 7 days. Click any bar to filter; filters stack.")


def p_signin(tid, sid):
    r = q("SELECT * FROM signins WHERE tenant_id=? AND id=?", tid, sid)
    if not r:
        return None
    r = r[0]
    raw = json.loads(r["raw"])
    ca = raw.get("appliedConditionalAccessPolicies") or []
    kv = [("Time", when(r["created"])), ("User", a(url(f"/t/{tid}/signins", user=r["upn"]), r["upn"])),
          ("App", e(r["app"])), ("Client type", e(r["client_app"])), ("IP", a(url(f"/t/{tid}/signins", ip=r["ip"]), r["ip"])),
          ("Location", e(", ".join(x for x in (r["city"], (raw.get("location") or {}).get("state"), r["country"]) if x))),
          ("Result", "Success" if r["error_code"] == 0 else f'Failed: {e(r["error_code"])} {e(r["failure_reason"])}'),
          ("Conditional Access", e(r["ca_status"])), ("Risk during sign-in", e(r["risk_level"])),
          ("Device", e(" / ".join(str(v) for v in ((raw.get("deviceDetail") or {}).get(k) for k in ("displayName", "operatingSystem", "browser")) if v)))]
    cat = table(["Policy", "Result", "Controls"], [(a(f"/t/{tid}/ca/{c.get('id')}", c.get("displayName")), e(c.get("result")),
                                                   e(", ".join(c.get("enforcedGrantControls") or []))) for c in ca], "No policies applied.")
    body = tabs(tid, "/signins") + table(["Field", "Value"], kv).replace("<table>", '<table class="kv">') + \
        "<h2>Conditional Access policies evaluated</h2>" + cat + "<h2>Raw record</h2><pre>" + e(json.dumps(localize(raw, True), indent=2)) + "</pre>"
    return page("Sign-in", tcrumbs(tid, (f"/t/{tid}/signins", "Sign-ins"), (url(f"/t/{tid}/signins", user=r["upn"]), r["upn"]),
                                   (None, show(r["created"]))), body)


def event_table(tid, rows, sort=None):
    return table(["Time", "Workload", "Operation", "User", "IP", "Result"], [
        (a(f"/t/{tid}/event/{r['id']}", show(r["creation_time"])),
         a(url(f"/t/{tid}/activity", workload=r["workload"]), r["workload"]),
         a(url(f"/t/{tid}/events", workload=r["workload"], op=r["operation"]), r["operation"]),
         a(url(f"/t/{tid}/events", user=r["user_id"]), r["user_id"]) if "user_id" in r.keys() else "",
         a(url(f"/t/{tid}/events", ip=r["client_ip"]), r["client_ip"]) if r["client_ip"] else "—",
         a(f"/t/{tid}/event/{r['id']}", r["result_status"]) if r["result_status"] else "—") for r in rows], "No events.", sort)


def p_activity(tid, params):
    wl = params.get("workload")
    base = f"/t/{tid}/activity"
    days = last_days()
    if not wl:
        rows = [(r["workload"], r["n"]) for r in q("SELECT workload, COUNT(*) n FROM events WHERE tenant_id=? GROUP BY 1 ORDER BY 2 DESC", tid)]
        by = collections.defaultdict(dict)
        for r in q("SELECT local_day(creation_time) d, workload, COUNT(*) n FROM events WHERE tenant_id=? AND creation_time>=? GROUP BY 1,2", tid, day_range(days[0])[0]):
            by[r["d"]][r["workload"]] = r["n"]
        users = [(r["user_id"], r["n"]) for r in q("SELECT user_id, COUNT(*) n FROM events WHERE tenant_id=? GROUP BY 1 ORDER BY 2 DESC LIMIT 15", tid)]
        body = tabs(tid, "/activity") + '<div class="card"><b>Audit events per day, by workload</b>' + \
            stacked_days(by, [r[0] for r in rows], days, link=lambda d, k: url(f"/t/{tid}/events", workload=k, day=d)) + "</div>" + \
            '<div class="grid2"><div><h2>Workloads</h2>' + barlist(rows, lambda v: url(base, workload=v)) + \
            '</div><div><h2>Most active accounts</h2>' + barlist(users, lambda v: url(f"/t/{tid}/events", user=v)) + "</div></div>"
        return page("Activity", tcrumbs(tid, (None, "Activity")), body,
                    "Unified audit log from the Management Activity API. Pick a workload to see its operations.")
    ops = [(r["operation"], r["n"]) for r in q("SELECT operation, COUNT(*) n FROM events WHERE tenant_id=? AND workload=? GROUP BY 1 ORDER BY 2 DESC", tid, wl)]
    by = collections.defaultdict(dict)
    top = [o for o, _ in ops[:6]]
    for r in q("SELECT local_day(creation_time) d, operation, COUNT(*) n FROM events WHERE tenant_id=? AND workload=? AND creation_time>=? GROUP BY 1,2",
               tid, wl, day_range(days[0])[0]):
        k = r["operation"] if r["operation"] in top else "Other"
        by[r["d"]][k] = by[r["d"]].get(k, 0) + r["n"]
    body = tabs(tid, "/activity") + f'<div class="card"><b>{e(wl)} events per day, top operations</b>' + \
        stacked_days(by, top + (["Other"] if len(ops) > 6 else []), days,
                     link=lambda d, k: url(f"/t/{tid}/events", workload=wl, op=None if k == "Other" else k, day=d)) + \
        "</div><h2>Operations</h2>" + \
        barlist(ops, lambda v: url(f"/t/{tid}/events", workload=wl, op=v))
    return page(wl, tcrumbs(tid, (base, "Activity"), (None, wl)), body, "Pick an operation to see each event.")


def p_events(tid, params):
    where, args = ["tenant_id=?"], [tid]
    title = []
    if params.get("ops") in EVENT_OPS:
        label, cond = EVENT_OPS[params["ops"]]
        where.append(cond)
        title.append(label)
    for k, col in (("workload", "workload"), ("op", "operation"), ("user", "user_id"), ("ip", "client_ip")):
        if params.get(k):
            where.append(f"{col}=? COLLATE NOCASE")
            args.append(params[k])
            title.append(params[k])
    if params.get("day"):
        where.append("creation_time>=? AND creation_time<?")
        args += day_range(params["day"])
        title.append(params["day"])
    w = " AND ".join(where)
    n = q1(f"SELECT COUNT(*) FROM events WHERE {w}", *args)
    pg = int(params["page"]) if str(params.get("page", "")).isdigit() and int(params["page"]) > 0 else 1
    sc, sd = order_by(params, len(EVENT_COLS))
    rows = q(f"SELECT id, creation_time, workload, operation, user_id, client_ip, result_status FROM events WHERE {w} "
             f"ORDER BY {sort_sql(EVENT_COLS, sc, sd, 'creation_time DESC')} LIMIT ? OFFSET ?", *args, PAGE, (pg - 1) * PAGE)
    base = f"/t/{tid}/events"
    keep = {k: v for k, v in params.items() if k not in ("page", "sort", "dir")}
    ordered = {**keep, "sort": params.get("sort"), "dir": params.get("dir")}
    srt = (lambda i, d: url(base, **{**keep, "sort": i, "dir": d}), sc, sd, range(len(EVENT_COLS))) if n > PAGE else None
    users = [(r["user_id"], r["n"]) for r in q(f"SELECT user_id, COUNT(*) n FROM events WHERE {w} GROUP BY 1 ORDER BY 2 DESC LIMIT 10", *args)]
    ips = [(r["client_ip"], r["n"]) for r in q(f"SELECT client_ip, COUNT(*) n FROM events WHERE {w} GROUP BY 1 ORDER BY 2 DESC LIMIT 10", *args)]
    dayrows = [(r["d"], r["n"]) for r in q(f"SELECT local_day(creation_time) d, COUNT(*) n FROM events WHERE {w} GROUP BY 1 ORDER BY 1 DESC", *args)]
    active = " · ".join(f"{e(k)} = {e(v)} ({a(url(base, **{x: y for x, y in keep.items() if x != k}), 'remove')})" for k, v in keep.items())
    body = tabs(tid, "/activity") + (f'<div class="card">Filters: {active}</div>' if active else "") + \
        '<div class="grid2"><div><h2>By account</h2>' + barlist(users, lambda v: url(base, **{**keep, "user": v})) + \
        '</div><div><h2>By IP address</h2>' + barlist(ips, lambda v: url(base, **{**keep, "ip": v})) + \
        '</div><div><h2>By day</h2>' + barlist(dayrows, lambda v: url(base, **{**keep, "day": v})) + "</div></div>" + \
        f"<h2>Events ({n:,})</h2>" + pager(base, ordered, pg, n) + event_table(tid, rows, srt) + pager(base, ordered, pg, n)
    crumbs = [(f"/t/{tid}/activity", "Activity")]
    if params.get("workload"):
        crumbs.append((url(f"/t/{tid}/activity", workload=params["workload"]), params["workload"]))
    return page(" · ".join(title) or "All audit events", tcrumbs(tid, *crumbs, (None, params.get("op") or "Events")), body,
                "Click any bar to narrow further, or an event time to see the full record.")


def p_event(tid, eid):
    r = q("SELECT * FROM events WHERE tenant_id=? AND id=?", tid, eid)
    if not r:
        return None
    r = r[0]
    raw = json.loads(r["raw"])
    kv = [("Time", when(r["creation_time"])), ("Workload", a(url(f"/t/{tid}/activity", workload=r["workload"]), r["workload"])),
          ("Operation", a(url(f"/t/{tid}/events", workload=r["workload"], op=r["operation"]), r["operation"])),
          ("User", a(url(f"/t/{tid}/events", user=r["user_id"]), r["user_id"])),
          ("Client IP", a(url(f"/t/{tid}/events", ip=r["client_ip"]), r["client_ip"]) if r["client_ip"] else "—"),
          ("Result", e(r["result_status"])), ("Feed", e(r["content_type"])), ("Record type", e(r["record_type"])),
          ("Record ID", e(r["id"]))]
    params = raw.get("Parameters") or []
    ptab = table(["Parameter", "Value"], [(e(x.get("Name")), e(localize(x.get("Value")))) for x in params]) if params else ""
    body = tabs(tid, "/activity") + table(["Field", "Value"], kv).replace("<table>", '<table class="kv">') + \
        (f"<h2>Parameters</h2>{ptab}" if ptab else "") + "<h2>Raw record</h2><pre>" + e(json.dumps(localize(raw, True), indent=2)) + "</pre>"
    return page(r["operation"], tcrumbs(tid, (f"/t/{tid}/activity", "Activity"),
                                        (url(f"/t/{tid}/activity", workload=r["workload"]), r["workload"]),
                                        (url(f"/t/{tid}/events", workload=r["workload"], op=r["operation"]), r["operation"]),
                                        (None, show(r["creation_time"]))), body)


def p_roles(tid):
    p = posture(tid)
    users = {u["id"]: u for u in p["users"]}
    rows = []
    for r in sorted(p["roles"], key=lambda r: -len(r.get("members", []))):
        mem = r.get("members", [])
        nomfa = [m for m in mem if m["id"] in users and users[m["id"]]["_mfa_ok"] is False]
        rl = url(f"/t/{tid}/role", name=r["displayName"])
        rows.append((a(rl, r["displayName"]), a(rl, len(mem)),
                     f'<a href="{e(url(f"/t/{tid}/users", f="admins_nomfa"))}"><span class="sev High">{len(nomfa)}</span></a>' if nomfa else "0",
                     e(strip_tags(r.get("description")))))
    return page("Admin roles", tcrumbs(tid, (None, "Admin roles")),
                tabs(tid, "/roles") + table(["Role", "Members#", "Without MFA#", "Description"], rows),
                "Directory roles with at least one member.")


def p_role(tid, params):
    p = posture(tid)
    r = next((x for x in p["roles"] if x["displayName"] == params.get("name")), None)
    if not r:
        return None
    users = {u["id"]: u for u in p["users"]}
    rows = []
    for m in r.get("members", []):
        u = users.get(m["id"])
        rows.append((a(f"/t/{tid}/user/{m['id']}", m.get("displayName")) if u else e(m.get("displayName")),
                     e(m.get("userPrincipalName") or "(service principal or group)"),
                     ("Yes" if u["_mfa_ok"] else "Unknown" if u["_mfa_ok"] is None else '<span class="sev High">No</span>') if u else "—",
                     when(u["_last"]) if u else "—", e(", ".join(x for x in u["_roles"] if x != r["displayName"])) if u else ""))
    body = tabs(tid, "/roles") + f'<div class="card">{e(strip_tags(r.get("description")))}</div>' + \
        table(["Member", "Sign-in name", "MFA", "Last sign-in", "Other roles"], rows)
    return page(r["displayName"], tcrumbs(tid, (f"/t/{tid}/roles", "Admin roles"), (None, r["displayName"])), body)


CA_STATE = {"enabled": "On", "disabled": "Off", "enabledForReportingButNotEnforced": "Report-only"}


def p_ca(tid, params):
    p = posture(tid)
    sd = p["security_defaults"]
    pol = p["ca"]
    if params.get("state") == "report":
        pol = [x for x in pol if x.get("state") == "enabledForReportingButNotEnforced"]
    since7 = (utcnow() - dt.timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%S")
    rows = []
    for x in sorted(pol, key=lambda x: (x.get("state") != "enabled", x.get("displayName") or "")):
        g = (x.get("grantControls") or {})
        hits = q1("SELECT COUNT(*) FROM signins WHERE tenant_id=? AND created>=? AND raw LIKE ?", tid, since7, f'%{x["id"]}%')
        cl = f"/t/{tid}/ca/{x['id']}"
        rows.append((a(cl, x.get("displayName")), a(cl, CA_STATE.get(x.get("state"), x.get("state"))),
                     e(", ".join(g.get("builtInControls") or [])) or ("Block" if "block" in (g.get("builtInControls") or []) else "—"),
                     e(ca_scope(x)), a(cl, f"{hits:,}"), when(x.get("modifiedDateTime") or x.get("createdDateTime"))))
    sdline = f'Security defaults: <b>{"On" if isinstance(sd, dict) and sd.get("isEnabled") else "Off"}</b>'
    return page("Conditional Access", tcrumbs(tid, (None, "Conditional Access")),
                tabs(tid, "/ca") + f'<div class="card">{sdline}</div>' +
                table(["Policy", "State", "Grant controls", "Applies to", "Sign-ins evaluated (7d)#", "Last changed"], rows),
                "Policies from Entra ID. Click one for its full definition and the sign-ins it touched.")


def ca_scope(x):
    c = (x.get("conditions") or {})
    u = c.get("users") or {}
    ap = c.get("applications") or {}
    who = ", ".join(u.get("includeUsers") or []) or (f"{len(u.get('includeGroups') or [])} group(s)" if u.get("includeGroups") else "") \
        or (f"{len(u.get('includeRoles') or [])} role(s)" if u.get("includeRoles") else "")
    apps = ", ".join(ap.get("includeApplications") or [])
    return f"Users: {who or '—'}; apps: {apps or '—'}"


def p_ca_one(tid, pid):
    p = posture(tid)
    x = next((y for y in p["ca"] if y["id"] == pid), None)
    if not x:
        return None
    since7 = (utcnow() - dt.timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%S")
    sis = q("SELECT * FROM signins WHERE tenant_id=? AND created>=? AND raw LIKE ? ORDER BY created DESC LIMIT 50", tid, since7, f'%{pid}%')
    results = collections.Counter()
    for s in sis:
        for c in json.loads(s["raw"]).get("appliedConditionalAccessPolicies") or []:
            if c.get("id") == pid:
                results[c.get("result")] += 1
    body = tabs(tid, "/ca") + '<div class="tiles">' + tile("State", CA_STATE.get(x.get("state"), x.get("state"))) + \
        "".join(tile(f"Result: {k}", n, "last 50 sign-ins") for k, n in results.items()) + "</div>" + \
        f'<div class="card">{e(ca_scope(x))}</div><h2>Recent sign-ins evaluated by this policy</h2>' + signin_table(tid, sis) + \
        "<h2>Full definition</h2><pre>" + e(json.dumps(localize(x, True), indent=2)) + "</pre>"
    return page(x.get("displayName"), tcrumbs(tid, (f"/t/{tid}/ca", "Conditional Access"), (None, x.get("displayName"))), body)


def p_licenses(tid):
    p = posture(tid)
    rows = []
    for s in sorted(p["skus"].values(), key=lambda s: -s.get("consumedUnits", 0)):
        en = (s.get("prepaidUnits") or {}).get("enabled", 0)
        ll = f"/t/{tid}/license/{s['skuId']}"
        rows.append((a(ll, s["skuPartNumber"]), a(ll, f"{en:,}"), a(ll, f"{s.get('consumedUnits', 0):,}"),
                     f"{max(0, en - s.get('consumedUnits', 0)):,}", e(s.get("capabilityStatus")), f"{len(s.get('servicePlans') or [])}"))
    return page("Licenses", tcrumbs(tid, (None, "Licenses")),
                tabs(tid, "/licenses") + table(["License", "Purchased#", "Assigned#", "Unassigned#", "Status", "Service plans#"], rows))


def p_license(tid, sku):
    p = posture(tid)
    s = p["skus"].get(sku)
    if not s:
        return None
    holders = [u for u in p["users"] if any(l["skuId"] == sku for l in u.get("assignedLicenses", []))]
    urows = [(a(f"/t/{tid}/user/{u['id']}", u.get("displayName")), e(u.get("userPrincipalName")),
              "Enabled" if u.get("accountEnabled") else '<span class="sev Medium">Disabled</span>', when(u["_last"]),
              '<span class="sev Low">stale</span>' if u["_stale"] else "") for u in sorted(holders, key=lambda u: u.get("displayName") or "")]
    prow = [(e(sp.get("servicePlanName")), e(sp.get("provisioningStatus")), e(sp.get("appliesTo"))) for sp in s.get("servicePlans") or []]
    body = tabs(tid, "/licenses") + f"<h2>Assigned to ({len(holders)})</h2>" + table(["User", "Sign-in name", "State", "Last sign-in", ""], urows) + \
        f"<h2>Service plans ({len(prow)})</h2>" + table(["Plan", "Status", "Applies to"], prow)
    return page(s["skuPartNumber"], tcrumbs(tid, (f"/t/{tid}/licenses", "Licenses"), (None, s["skuPartNumber"])), body)


def p_score(tid, params):
    p = posture(tid)
    sc = p["score"]
    if not sc:
        return page("Secure Score", tcrumbs(tid, (None, "Secure Score")), tabs(tid, "/score") + '<div class="card muted">No Secure Score yet.</div>')
    prof = {c["id"]: c for c in snap(tid, "score_controls")[0]}
    cat = params.get("cat")
    rows = []
    for cs in sc.get("controlScores") or []:
        pr = prof.get(cs["controlName"], {})
        mx = pr.get("maxScore") or 0
        got = cs.get("score") or 0
        if pr.get("deprecated") or (cat and cs.get("controlCategory") != cat):
            continue
        rows.append((mx - got, cs, pr, mx, got))
    rows.sort(key=lambda r: -r[0])
    cats = collections.Counter()
    gaps = collections.Counter()
    for cs in sc.get("controlScores") or []:
        pr = prof.get(cs["controlName"], {})
        cats[cs.get("controlCategory")] += cs.get("score") or 0
        gaps[cs.get("controlCategory")] += (pr.get("maxScore") or 0) - (cs.get("score") or 0)
    hist = sorted(p["scores"], key=lambda s: s["createdDateTime"])
    hrow = " → ".join(f'{s["createdDateTime"][5:10]}: {pct(s["currentScore"], s["maxScore"])}%' for s in hist[-8:])
    catpills = '<a class="pill %s" href="%s">All</a>' % ("" if cat else "on", e(f"/t/{tid}/score")) + "".join(
        f'<a class="pill {"on" if c == cat else ""}" href="{e(url(f"/t/{tid}/score", cat=c))}">{e(c)} ({gaps[c]:.0f} pts open)</a>' for c in cats)
    body = tabs(tid, "/score") + '<div class="tiles">' + tile("Secure Score", f"{pct(sc['currentScore'], sc['maxScore'])}%",
                                                              f"{sc['currentScore']:.1f} of {sc['maxScore']:.1f}") + \
        tile("Licensed users", sc.get("licensedUserCount")) + tile("Points available", f"{sc['maxScore'] - sc['currentScore']:.0f}") + "</div>" + \
        f'<div class="card"><b>Trend</b> <span class="muted">{e(hrow)}</span></div>' + catpills + \
        "<h2>Improvement actions, biggest gain first</h2>" + table(
            ["Action", "Category", "Points open#", "Score#", "User impact", "Cost", "Status"],
            [(a(f"/t/{tid}/score/{cs['controlName']}", pr.get("title") or cs["controlName"]),
              a(url(f"/t/{tid}/score", cat=cs.get("controlCategory")), cs.get("controlCategory")),
              f"{gap:.1f}", f"{got:.1f} / {mx:.0f}", e(pr.get("userImpact")), e(pr.get("implementationCost")),
              e(cs.get("implementationStatus") and strip_tags(cs["implementationStatus"])[:80])) for gap, cs, pr, mx, got in rows])
    return page("Secure Score", tcrumbs(tid, (None, "Secure Score")), body, f"Microsoft Secure Score as of {e(sc['createdDateTime'][:10])}.")


def p_score_one(tid, name):
    p = posture(tid)
    sc = p["score"] or {}
    cs = next((c for c in sc.get("controlScores") or [] if c["controlName"] == name), None)
    pr = next((c for c in snap(tid, "score_controls")[0] if c["id"] == name), None)
    if not cs and not pr:
        return None
    pr = pr or {}
    cs = cs or {}
    kv = [("Category", e(cs.get("controlCategory") or pr.get("controlCategory"))),
          ("Score", f"{cs.get('score', 0):.1f} of {pr.get('maxScore', 0):.0f}"),
          ("Status", e(strip_tags(cs.get("implementationStatus")))), ("User impact", e(pr.get("userImpact"))),
          ("Implementation cost", e(pr.get("implementationCost"))), ("Tier", e(pr.get("tier"))),
          ("Threats", e(", ".join(pr.get("threats") or []))),
          ("Fix it in", a(pr.get("actionUrl"), "Microsoft admin portal ›") if pr.get("actionUrl") else "—")]
    body = tabs(tid, "/score") + table(["Field", "Value"], kv).replace("<table>", '<table class="kv">') + \
        f'<h2>What to do</h2><div class="card">{e(strip_tags(pr.get("remediation")))}</div>' + \
        f'<h2>Effect on users</h2><div class="card">{e(strip_tags(pr.get("remediationImpact")))}</div>' + \
        "<h2>Raw data</h2><pre>" + e(json.dumps(localize({"score": cs, "profile": pr}, True), indent=2)) + "</pre>"
    return page(pr.get("title") or name, tcrumbs(tid, (f"/t/{tid}/score", "Secure Score"), (None, pr.get("title") or name)), body)


KIND_LABEL = {"new": "New finding", "escalated": "Severity raised", "evidence": "New activity",
              "resolved": "Resolved", "failure": "Collector failure"}


ALERT_COLS = ["al.created", "t.name", "CASE al.sev WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 WHEN 'Low' THEN 4 ELSE 5 END",
              "al.kind", "al.title"]


def p_alerts(params):
    try:
        q1("SELECT 1 FROM alerts LIMIT 1")
    except Exception:
        return page("Alerts", [("/", "All tenants"), (None, "Alerts")], '<div class="card muted">No alerts yet.</div>')
    where, args = ["1=1"], []
    for k, col in (("tenant", "al.tenant_id"), ("kind", "kind"), ("sev", "sev"), ("key", "key")):
        if params.get(k):
            where.append(f"{col}=?")
            args.append(params[k])
    if params.get("sent") == "no":
        where.append("notify=1 AND delivered_at IS NULL")
    w = " AND ".join(where)
    n = q1(f"SELECT COUNT(*) FROM alerts al WHERE {w}", *args)
    pg = int(params["page"]) if str(params.get("page", "")).isdigit() and int(params["page"]) > 0 else 1
    sc, sd = order_by(params, len(ALERT_COLS))
    rows = q(f"SELECT al.*, t.name tname FROM alerts al LEFT JOIN tenants t USING(tenant_id) WHERE {w} "
             f"ORDER BY {sort_sql(ALERT_COLS, sc, sd, 'al.id DESC')} LIMIT ? OFFSET ?", *args, PAGE, (pg - 1) * PAGE)
    keep = {k: v for k, v in params.items() if k not in ("page", "sort", "dir")}
    ordered = {**keep, "sort": params.get("sort"), "dir": params.get("dir")}
    srt = (lambda i, d: url("/alerts", **{**keep, "sort": i, "dir": d}), sc, sd, (0, 1, 2, 3, 4)) if n > PAGE else None
    waiting = q1("SELECT COUNT(*) FROM alerts WHERE notify=1 AND delivered_at IS NULL")
    sent = q1("SELECT COUNT(*) FROM alerts WHERE delivered_at IS NOT NULL")

    def delivery(r):
        if not r["notify"]:
            return '<span class="muted">below threshold, not sent</span>'
        if r["delivered_at"]:
            return f'Sent to {e(r["delivered_to"])} {when(r["delivered_at"])}'
        if r["error"]:
            return f'<span class="sev High">Failed</span> <span class="muted">{e(r["error"])}</span>'
        return '<a href="/alerts?sent=no"><span class="sev Medium">Waiting</span></a> <span class="muted">no channel set up yet</span>'

    def items(r):
        its = [i for i in json.loads(r["new_items"] or "[]") if not re.match(r"^[0-9a-fA-F-]{30,}$", i)]
        return e(", ".join(its[:6]) + (f" +{len(its) - 6}" if len(its) > 6 else ""))
    trows = [(when(r["created"]),
              a(f'/t/{r["tenant_id"]}', r["tname"]) if r["tname"] else '<span class="muted">system</span>',
              f'<a href="{e(url("/alerts", **{**keep, "sev": r["sev"]}))}"><span class="sev {e(r["sev"])}">{e(r["sev"])}</span></a>',
              a(url("/alerts", **{**keep, "kind": r["kind"]}), KIND_LABEL.get(r["kind"], r["kind"])),
              a(r["link"] or "/", r["title"]) + f'<div class="muted">{e(localize(r["detail"]))}</div>',
              items(r), a(url("/alerts", key=r["key"]), "history"), delivery(r)) for r in rows]
    active = " · ".join(f"{e(k)} = {e(v)} ({a(url('/alerts', **{x: y for x, y in keep.items() if x != k}), 'remove')})"
                        for k, v in keep.items())
    body = '<div class="tiles">' + tile("Alerts recorded", f"{q1('SELECT COUNT(*) FROM alerts'):,}", "", "/alerts") + \
        tile("Sent", f"{sent:,}") + tile("Waiting to send", f"{waiting:,}", "no channel set up" if waiting else "", url("/alerts", sent="no")) + \
        "</div>" + (f'<div class="card">Filters: {active}</div>' if active else "") + pager("/alerts", ordered, pg, n) + \
        table(["Time", "Tenant", "Severity", "Change", "Finding", "New items", "", "Delivery"], trows, "No alerts.", srt) + \
        pager("/alerts", ordered, pg, n)
    return page("Alerts", [("/", "All tenants"), (None, "Alerts")], body,
                "Every change in findings: new, severity raised, new activity, resolved. High and Critical are sent.")


def storage():
    """Database and raw audit files together, how fast they grow (events of the last 7 full days), and what is left."""
    import shutil
    import m365lib as ML
    gb = lambda n: f"{n / 1e9:.1f} GB"
    db_size = sum(os.path.getsize(p) for p in (ML.DB_PATH, ML.DB_PATH + "-wal") if os.path.exists(p))
    n = q1("SELECT COUNT(*) FROM events") or 0
    week = q1("SELECT COUNT(*) FROM events WHERE creation_time>=?", iso(utcnow() - dt.timedelta(days=7))) or 0
    free = shutil.disk_usage(os.path.dirname(ML.DB_PATH)).free
    grow = f"about {gb(db_size / n * week * 52)} a year at last week's pace · " if n else ""
    return gb(db_size), f"{grow}{gb(free)} free"


def p_health(_):
    runs = q("SELECT r.*, t.name FROM runs r LEFT JOIN tenants t USING(tenant_id) ORDER BY started DESC LIMIT 50")
    cur = q("SELECT c.*, t.name FROM cursor c LEFT JOIN tenants t USING(tenant_id) ORDER BY 1, 2")
    snaps = q("SELECT s.tenant_id, s.kind, s.taken, s.ok, t.name FROM snapshots s LEFT JOIN tenants t USING(tenant_id) ORDER BY 1, 2")
    body = "<h2>Audit feed cursors</h2>" + table(["Tenant", "Feed", "Collected up to", ""], [
        (a(f'/t/{r["tenant_id"]}', r["name"] or r["tenant_id"]), e(r["content_type"]), when(r["last_end"]), e(ago(r["last_end"]))) for r in cur]) + \
        "<h2>Posture snapshot</h2>" + table(["Tenant", "Data", "Taken", "State"], [
            (a(f'/t/{r["tenant_id"]}', r["name"] or r["tenant_id"]), e(r["kind"]), e(ago(r["taken"])), "OK" if r["ok"] else '<span class="sev Medium">stale</span>') for r in snaps]) + \
        "<h2>Recent runs</h2>" + table(["Tenant", "Started", "Took", "New blobs#", "New events#", "New sign-ins#", "Snapshot", "Result"], [
            (a(f'/t/{r["tenant_id"]}', r["name"] or r["tenant_id"]), when(r["started"]), f'{int((parse(r["finished"]) - parse(r["started"])).total_seconds())} s',
             f'{r["blobs_new"]:,}', f'{r["events_new"]:,}', f'{r["signins_new"]:,}', "yes" if r["snapshot"] else "",
             "OK" if r["ok"] else f'<span class="sev High">Error</span> <span class="muted">{e(r["error"])}</span>') for r in runs])
    totals = '<div class="tiles">' + tile("Storage used", *storage()) + tile("Audit events stored", f'{q1("SELECT COUNT(*) FROM events"):,}') + \
        tile("Sign-ins stored", f'{q1("SELECT COUNT(*) FROM signins"):,}') + tile("Audit blobs", f'{q1("SELECT COUNT(*) FROM blobs"):,}') + \
        tile("Last run", ago(q1("SELECT MAX(finished) FROM runs"))) + \
        tile("m365tool version", V.SHORT, f"Build {V.BUILD} · {e(V.display_build_date())}", "/about") + "</div>"
    return page("Collector health", [("/", "All tenants"), (None, "Collector health")], totals + body,
                "The collector runs every 15 minutes. Microsoft keeps audit feed content for 7 days.")


# ---------------------------------------------------------------- mail threats
def user_link(tid, upn):
    """A mailbox or actor -> its user page when it is a directory user, else its sign-ins."""
    if not upn:
        return "—"
    k = upn.lower()
    u = next((u for u in posture(tid)["users"] if k in {(u.get("userPrincipalName") or "").lower(), (u.get("mail") or "").lower()}
              or f"smtp:{k}" in {x.lower() for x in u.get("proxyAddresses") or []}), None)
    return a(f"/t/{tid}/user/{u['id']}", upn) if u else a(url(f"/t/{tid}/signins", user=upn), upn)


# ---------------------------------------------------------------- message finder and message history
import time as _time
import mailrules as MR, mailtrace as MT

JOBS, JLOCK = {}, threading.Lock()


def job(key, fn, fresh=False):
    """Run fn() once in the background per key; pages poll with an auto-refresh until it is done."""
    zone = zone_name()
    key = (zone, *key)                  # results hold sentences with times in them
    with JLOCK:
        for k in [k for k, j in JOBS.items() if j["state"] == "done" and _time.time() - j["t"] > 900]:
            del JOBS[k]
        j = JOBS.get(key)
        if j and fresh and j["state"] == "done":
            j = None
        if not j:
            j = {"state": "running", "t": _time.time(), "started": _time.time(), "result": None, "error": None}
            JOBS[key] = j

            def run():
                set_zone(zone)
                try:
                    j["result"] = fn()
                except Exception as ex:
                    j["error"] = str(ex)
                j["state"], j["t"] = "done", _time.time()
            threading.Thread(target=run, daemon=True).start()
        return j


def waiting(title, crumbs, body, j, what):
    secs = int(_time.time() - j["started"])
    return page(title, crumbs, body + f'<div class="card"><b>{e(what)}…</b> {secs}s so far. The first lookup after a while '
                f'signs in to Exchange and takes about 15 seconds; later ones are quicker. This page refreshes by itself.</div>',
                refresh=2)


DATE_RX = re.compile(r"\d{4}-\d{2}-\d{2}$")
FIELDS = (("from", "From", "Sender address or part of it, e.g. bob@contoso.com, @contoso.com or contoso"),
          ("to", "To", "Recipient address or part of it"),
          ("subject", "Subject contains", "Part of the subject"),
          ("text", "Message text contains", "Words in the body (needs the Mail.Read permission)"))


GW_ICON = {"ok": ("okb", "OK"), "warn": ("Medium", "Review"), "bad": ("High", "Problem"), "info": ("Info", "Info")}


def p_gateway(tid, params):
    """Email gateway coverage check (gateway.py): can outside mail reach a mailbox without the gateway?"""
    import gateway as GW
    T = f"/t/{tid}"
    crumbs = tcrumbs(tid, (None, "Email gateway"))
    j = job(("gateway", tid), lambda: GW.check(con(), tid), fresh=params.get("fresh") == "1")
    if j["state"] != "done":
        return page("Email gateway", crumbs, tabs(tid, "/mail-gateway") + f'<div class="card"><b>Checking…</b> '
                    f'{int(_time.time() - j["started"])}s so far. This page refreshes by itself.</div>', refresh=2)
    if j["error"]:
        return page("Email gateway", crumbs, tabs(tid, "/mail-gateway") + f'<div class="card msg bad">Check failed: {e(j["error"])}</div>')
    r = j["result"]
    body = tabs(tid, "/mail-gateway")
    if not r.get("ok"):
        return page("Email gateway", crumbs, body + f'<div class="card">{e(r.get("error"))}</div>')
    G = r.get("vendor") or "the gateway"
    cls, word = GW_ICON[r.get("status", "info")]
    body += (f'<div class="card"><span class="sev {cls}">{word}</span> <b>{e(r["summary"])}</b><br><span class="muted">From the '
             f'Exchange inventory of {e(ago(r["taken"]))} and {GW.DAYS} days of message trace. '
             f'{a(url(f"{T}/mail-gateway", fresh=1), "Check again now")}</span></div>')
    rows = []
    for c in r["checks"]:
        k, w = GW_ICON[c["status"]]
        extra = "".join(f'<br><span class="muted">{e(x)}</span>' for x in c["items"][:12])
        links = " ".join(a(f"{T}/{h}", t + " ›") for t, h in c["links"])
        rows.append((f'<span class="sev {k}">{w}</span>', f'<b>{e(c["title"])}</b><br>{e(c["text"])}{extra}'
                     + (f"<br>{links}" if links else "")))
    body += "<h2>Checks</h2>" + table(["", "What was checked"], rows)
    ev = r.get("evidence")
    if ev:
        body += (f'<h2>Outside mail in the last {ev["days"]} days</h2>' + table(["What happened", "Messages#"], [
            (f"Sent to {e(G)} and came back (delivered, or handled by Microsoft afterwards)", f'{ev["back"]:,}'),
            (f"Sent to {e(G)} and not sent back ({e(G)} held, quarantined or blocked it)", f'{ev["held"]:,}'),
            ("Stopped by Microsoft before it reached " + e(G) + " (rejected, failed or quarantined)", f'{ev["stopped"]:,}'),
            (f"<b>Delivered without {e(G)}</b>", f'<b>{ev["direct"]:,}</b>'),
            ("All outside messages", f'{ev["messages"]:,}')]))
        if ev["direct_list"]:
            body += table(["Received", "From", "To", "Subject"], [
                (when(x["received"]), e(x["sender"]), e(x["recipient"]),
                 a(url(f"{T}/message", mid=x["message_id"], d=(x["received"] or "")[:10]), x["subject"] or "(no subject)"))
                for x in ev["direct_list"]])
    body += "<h2>Your domains</h2>" + table(["Domain", "MX record", "How outside mail reaches it"], [
        (e(x["domain"]), e(", ".join(x["mx"]) or "—"), f'<span class="sev {GW_ICON[x["status"]][0]}">{GW_ICON[x["status"]][1]}</span> {e(x["how"])}')
        for x in r.get("domains") or []])
    if r.get("gateway_ips"):
        body += f'<p class="muted">{e(G)} sends mail back to Microsoft from {e(", ".join(r["gateway_ips"]))} (from the connector and rules).</p>'
    return page("Email gateway", crumbs, body, f"Can outside mail reach a mailbox without passing through {e(G)}? "
                "Read-only: nothing here changes the tenant.")


def p_mail_search(tid, params):
    T = f"/t/{tid}"
    f = {k: (params.get(k) or "").strip()[:200] for k, _, _ in FIELDS}
    today = local_today()
    f["start"] = params.get("start") if DATE_RX.match(params.get("start") or "") else (today - dt.timedelta(days=7)).isoformat()
    f["end"] = params.get("end") if DATE_RX.match(params.get("end") or "") else today.isoformat()
    ran = any(f[k] for k, _, _ in FIELDS) or params.get("go") == "1"
    form = (f'<form class="set msearch" method="get" action="{e(T)}/mail-search"><input type="hidden" name="go" value="1">'
            + "".join(f'<label>{e(lab)} <span class="hint">{e(h)}</span><input type="text" name="{k}" value="{e(f[k])}"></label>'
                      for k, lab, h in FIELDS)
            + f'<div class="dates"><label>From date<input type="date" name="start" value="{e(f["start"])}"></label>'
              f'<label>To date<input type="date" name="end" value="{e(f["end"])}"></label></div>'
            + '<p><button class="btn" type="submit">Find email</button> '
              f'{a(f"{T}/mail-search", "Clear")}</p>'
              '<p class="hint">Fill in any mix of fields. Searches every message that passed through Microsoft 365 in the '
              'last 90 days (inbound, outbound and internal), whatever folder it ended up in, including Junk, Deleted '
              'Items and quarantine. Pick a message to see its whole history.</p></form>')
    crumbs = tcrumbs(tid, (None, "Find email"))
    body = tabs(tid, "/mail-search") + form
    if not ran:
        n = q1("SELECT COUNT(DISTINCT message_id) FROM mail_trace WHERE tenant_id=?", tid) if \
            q1("SELECT 1 FROM sqlite_master WHERE name='mail_trace'") else 0
        return page("Find email", crumbs, body, f"{n or 0:,} messages from the last 90 days are copied here and searched instantly; "
                    "anything newer is asked from Exchange live.")
    key = ("search", tid, tuple(sorted(f.items())))
    j = job(key, lambda: MT.search(tid, f), fresh=params.get("fresh") == "1")
    if j["state"] == "running":
        return waiting("Find email", crumbs, body, j, "Searching")
    if j["error"]:
        return page("Find email", crumbs, body + f'<div class="card msg bad">Search failed: {e(j["error"])}</div>')
    res = j["result"]
    msgs = {}
    for r in res["rows"]:
        m = msgs.setdefault(r["message_id"] or r["trace_id"], {"r": r, "to": [], "st": set()})
        m["to"].append(r["recipient"])
        m["st"].add(r["status"])
        if (r["received"] or "") < (m["r"]["received"] or "~"):
            m["r"] = r
    order = sorted(msgs.values(), key=lambda m: m["r"]["received"] or "", reverse=True)
    held, pulled = {}, {}
    if q1("SELECT 1 FROM sqlite_master WHERE name='sophos_audit'"):
        import sophos as SO
        mids = [m["r"]["message_id"] for m in order[:500] if m["r"]["message_id"]]
        for i in range(0, len(mids), 400):
            chunk = mids[i:i + 400]
            for x in q(f"SELECT * FROM sophos_quarantine WHERE tenant_id=? AND mime_id IN ({','.join('?' * len(chunk))})", tid, *chunk):
                (pulled if x["kind"] == "post-delivery" else held).setdefault(x["mime_id"], []).append(x)
        legs, domains = {}, MT.org_domains(con(), tid)
        for r in res["rows"]:
            if (r["recipient"] or "").split("@")[-1].lower() in domains:
                legs.setdefault(r["message_id"], []).append(r)
        events = SO.audit_events(con(), tid) if SO.link(con(), tid)["tenant"] else []
        linked = bool(events or held)
    else:
        linked = False

    def sophos_cell(r):
        mid = r["message_id"]
        out = []
        for o in (SO.outcomes(events, r["sender"], r["subject"], legs.get(mid, []), held.get(mid, [])) if linked and mid else []):
            t = SO.STATE[o["state"]] + (SO.reason_text(o["reason"]) if o["reason"] else "",)
            if t not in out:
                out.append(t)
        cell = "<br>".join(f'<span class="sev {c}">{e(lab)}</span>' + (f" {e(why)}" if why else "") for c, lab, why in out)
        if mid in pulled:
            cell += ("<br>" if cell else "") + f'<span class="sev High">Pulled out after delivery</span> {e(SO.reason_text(pulled[mid][0]["reason"]))}'
        return cell
    rows = []
    for m in order[:500]:
        r = m["r"]
        sc = sophos_cell(r)
        link = url(f"{T}/message", mid=r["message_id"], d=(r["received"] or "")[:10]) if r["message_id"] else None
        to = ", ".join(sorted(set(m["to"]))[:3]) + (f" +{len(set(m['to'])) - 3}" if len(set(m["to"])) > 3 else "")
        rows.append(((a(link, show(r["received"], 16)) if link else e(show(r["received"], 16))),
                     e(r["sender"]), e(to), a(link, r["subject"] or "(no subject)") if link else e(r["subject"]),
                     # Microsoft calls it Delivered once Sophos has accepted it, even when Sophos then holds it
                     "Not delivered: Sophos holds it" if "Still in quarantine" in sc and len(set(m["to"])) == 1 else
                     e(", ".join(sorted(s for s in m["st"] if s))),
                     sc,
                     a(link, "History ›") if link else ""))
    notes = "".join(f'<div class="card msg">{e(n)}</div>' for n in res["notes"])
    body += notes + f'<h2>{len(order):,} message(s)' + (" (showing the newest 500)" if len(order) > 500 else "") + \
        f'</h2><p class="muted">{e(local_day(res["start"]))} to {e(local_day(res["end"]))} · ' + \
        a(url(f"{T}/mail-search", **{k: v for k, v in f.items() if v}, go=1, fresh=1), "Search again") + "</p>" + \
        table(["Received", "From", "To", "Subject", "Delivery", "Sophos quarantine", ""], rows,
              "No message matches. Check the dates, or use part of an address instead of the full name.")
    return page("Find email", crumbs, body)


KIND_LABEL = {"sent": "Sent", "transport": "Passed on", "verdict": "Scanned", "quarantine": "Quarantined", "sophos": "Sophos Email",
              "opened": "Opened", "moved": "Moved", "deleted": "Deleted", "purged": "Purged", "outside": "Left the organization",
              "created": "Created", "changed": "Changed", "other": "Other"}


def kind_icon(k):
    k = k if k in KIND_LABEL else "other"
    return f'<span class="ico k-{k}" title="{e(KIND_LABEL[k])}">{icon("created" if k == "changed" else k, label=KIND_LABEL[k])}</span>'


def quarantine_card(h):
    """The highlighted answer: was it in Sophos quarantine, why, who released it, is the sender allowed."""
    import sophos as SO
    out = ""
    for o in h.get("sophos_out") or []:
        c, lab = SO.STATE[o["state"]]
        d = h.get("sender_dns") if {o["reason"], *(o.get("others") or [])} & {"dmarc", "spf", "dkim"} else None
        why = e(SO.explain_reason(o))
        if d:
            why += (f'<br>Checked just now: <b>{e(d["domain"])}</b> ' + ("publishes an SPF record" if d["spf"] else "publishes <b>no SPF record</b>")
                    + (f' and a DMARC policy of “{e(d["dmarc_policy"] or "unreadable")}”.' if d["dmarc"] else " and no DMARC record."))
        out += (f'<div class="card quar q-{e(o["state"])}"><h2><span class="sev {c}">{e(lab)}</span> Sophos quarantine: {e(o["recipient"])}</h2>'
                + table(["", ""], [("<b>Now</b>", e(SO.explain_state(o, MT.fmt_time))), ("<b>Why</b>", why),
                                   ("<b>Allow list</b>", e(SO.explain_allow(o, MT.fmt_time)))])
                + f'<p>{a("https://central.sophos.com/manage/email/quarantine", "Open the Sophos Central quarantine")}</p></div>')
    return out


def p_message(tid, params):
    T = f"/t/{tid}"
    mid = (params.get("mid") or "").strip()
    if not re.fullmatch(r"<?[^\s<>]{3,400}>?", mid):
        return page("Message", tcrumbs(tid, (f"{T}/mail-search", "Find email"), (None, "Message")),
                    '<div class="card msg bad">That is not a message ID. Find the message first.</div>')
    d = params.get("d") if DATE_RX.match(params.get("d") or "") else None
    crumbs = tcrumbs(tid, (f"{T}/mail-search", "Find email"), (None, "Message history"))
    j = job(("msg", tid, mid), lambda: MT.history(tid, mid, d), fresh=params.get("fresh") == "1")
    if j["state"] == "running":
        return waiting("Message history", crumbs, tabs(tid, "/mail-search"), j, "Collecting everything about this message")
    if j["error"]:
        return page("Message history", crumbs, f'<div class="card msg bad">Lookup failed: {e(j["error"])}</div>')
    h = j["result"]
    who = lambda x: user_link(tid, x) if x and "@" in x else e(x)
    body = tabs(tid, "/mail-search")
    body += f'<div class="card"><h2>In short</h2><p>{e(MT.summary(h))}</p></div>'
    body += quarantine_card(h)
    if h["copies"]:
        rows = []
        for c in h["copies"]:
            if c.get("error"):
                rows.append((who(c["mailbox"]), e("Could not check: " + c["error"]), "—", "—"))
            elif c.get("folder") is None:
                rows.append((who(c["mailbox"]), "<b>Not in this mailbox any more</b> (not in any folder or Recoverable Items)", "—", "—"))
            else:
                rows.append((who(c["mailbox"]), e(c["folder"]), "Yes" if c.get("read") else "No" if c.get("read") is False else "—",
                             a(c["link"], "Open in Outlook on the web") if c.get("link") else
                             e("No direct link: the user brings it back with Recover deleted items, or an admin finds it with a Purview content search")))
        body += f'<h2>Where it is now</h2><p class="muted">Checked {e(show(h["checked"], 16))}. The Outlook link ' \
                'opens for the mailbox owner, or anyone with access to that mailbox.</p>' + \
                table(["Mailbox", "Folder", "Read", "Open"], rows)
    steps = []
    for s in h["steps"]:
        link = s.get("link")
        rec = a(link, s.get("link_text") or "Record") if link else ""
        steps.append((e(MT.fmt_time(s["time"], zone=False)), kind_icon(s["kind"]),
                      who(s["who"]), e(s["text"]), rec))
    body += "<h2>Step by step</h2>" + table(["When", "", "Who", "What happened", ""], steps,
                                            "No steps found for this message.")
    if h["rows"]:
        body += "<h2>Delivery per recipient</h2>" + table(
            ["Recipient", "Status", "Time", "From IP", "To IP", "Size#"],
            [(who(r["recipient"]), e(r["status"]), e(show(r["received"])), e(r["from_ip"]),
              e(r["to_ip"]), f'{(r["size"] or 0) // 1024:,} KB') for r in h["rows"]])
    for n in h["notes"]:
        body += f'<div class="card msg">{e(n)}</div>'
    body += (f'<details class="card"><summary><b>Look it up yourself in Microsoft\'s portals</b></summary><p>Message ID: '
             f'<code>{e(mid)}</code></p><ul><li>{a("https://admin.exchange.microsoft.com/#/messagetrace", "Exchange admin center: message trace")}'
             f' (paste the message ID)</li><li>{a("https://security.microsoft.com/threatexplorerv3", "Microsoft Defender: Explorer")}'
             f'</li><li>{a("https://purview.microsoft.com/audit/auditsearch", "Microsoft Purview: audit search")} (180 days of who did what)</li>'
             f'<li>{a("https://security.microsoft.com/quarantine", "Microsoft Defender: quarantine")}</li>'
             f'<li>{a("https://central.sophos.com/manage/email/quarantine", "Sophos Central: email quarantine")}</li></ul></details>')
    body += f'<p>{a(url(f"{T}/message", mid=mid, d=d, fresh=1), "Check again now")}</p>'
    return page(h["subject"] or "(no subject)", crumbs, body,
                f'From {e(h["sender"] or "?")} · every step links to its source record')


def p_mail_threats(tid, params):
    status = params.get("status") if params.get("status") in ("open", "expected", "resolved", "all") else "open"
    rows = mail_threat_rows(tid, status)
    base = f"/t/{tid}/mail-threats" if tid else "/mail-threats"
    pills = "".join(f'<a class="pill {"on" if status == s else ""}" href="{e(url(base, status=s))}">{lab}</a>'
                    for s, lab in (("open", "Open"), ("expected", "Expected"), ("resolved", "Resolved"), ("all", "All")))
    out = []
    for t in rows:
        T = f'/t/{t["tenant_id"]}'
        reasons = json.loads(t["reasons"] or "[]")
        out.append([f'<a href="{e(url(base, status="all"))}"><span class="sev {e(t["sev"])}">{e(t["sev"])}</span></a>'] +
                   ([a(T, t["tname"] or t["tenant_id"])] if not tid else []) +
                   [user_link(t["tenant_id"], t["mailbox"]) if "@" in (t["mailbox"] or "") else e(t["mailbox"]),
                    a(f'{T}/mail-threat/{t["id"]}', threat_label(t)), e(reasons[0] if reasons else ""),
                    user_link(t["tenant_id"], t["actor"]) if "@" in (t["actor"] or "") else e(t["actor"] or "—"),
                    a(f'{T}/mail-threat/{t["id"]}', show(t["last_seen"], 16)),
                    a(url(base, status=t["status"]), t["status"])])
    cols = ["Severity"] + (["Tenant"] if not tid else []) + ["Mailbox", "What", "Why it was flagged", "Changed by",
                                                              "Last change", "Status"]
    crumbs = [("/", "All tenants")] + ([(f"/t/{tid}", q1("SELECT name FROM tenants WHERE tenant_id=?", tid) or tid)] if tid else []) + \
        [(None, "Mail threats")]
    return page("Mail threats", crumbs, shown_note(params) + pills + table(cols, out, "No suspicious mailbox rules or forwards."),
                "Inbox rules, mailbox forwarding and mail flow rules that look like an attacker set them up. Each stays "
                "open until it is removed, turned off or cleared, or an admin marks it as expected.")


def rule_text(tid, t):
    """(what Exchange lists for this rule in the last hourly read, when it was read)."""
    r = q("SELECT taken, data FROM snapshots WHERE tenant_id=? AND kind='exo'", tid)
    d = json.loads(r[0]["data"]) if r else {}
    name = (t["rule_name"] or "").strip().lower()
    if t["kind"] == "inbox_rule":
        rows = [x for x in d.get("inbox_rules") or [] if (x.get("mailbox") or "").lower() == t["mailbox"] and
                (x.get("Name") or "").strip().lower() == name and str(x.get("Enabled")).lower() != "false"]
    elif t["kind"] == "transport_rule":
        rows = [x for x in d.get("transport_rules") or [] if (x.get("Name") or "").strip().lower() == name and
                (x.get("State") or "").lower() == "enabled"]
    else:
        rows = []
    return [str(x.get("Description") or "").strip() or "(Exchange gives no description)" for x in rows], (r[0]["taken"] if r else "")


def expect_card(tid, t):
    P = f"/t/{tid}/mail-threat/{t['id']}"
    admin = (getattr(LOCAL, "sess", None) or {}).get("role") == "admin"
    if t["status"] == "expected":
        return (f'<div class="card"><b>Marked as expected</b><p>This rule is silent while it stays as it is. If it changes, the alert comes back.</p>'
                + (btn(f"{P}/unexpect", "Alert on this again") if admin else "") + "</div>")
    if t["status"] != "open":
        return ""
    if not admin:
        return '<div class="card"><b>Expected?</b><p>An m365tool admin can mark this rule as expected.</p></div>'
    warn = ("<p><b>This one sends mail outside the organization.</b> Approve it only if the customer confirmed that the outside address is theirs "
            "and still wanted.</p>" if t["sev"] == "Critical" else "")
    return (f'<form class="set" method="post" action="{P}/expect">{hidden()}<input type="hidden" name="seen" value="{MR.version(t)}">'
            f'<fieldset><legend>Is this rule expected?</legend>{warn}<p>Marking it stops the banner and alerts for this rule, for everyone. '
            'If the rule changes in any way, the alert comes back.</p><label for="exnote">Why it is expected, and who confirmed it</label>'
            '<input type="text" id="exnote" name="note" required minlength="3" maxlength="300">'
            '<button class="btn" type="submit">Mark as expected</button></fieldset></form>')


def threat_post(tid, mid, act, f, ip):
    base = f"/t/{tid}/mail-threat/{mid}"
    if LOCAL.sess["role"] != "admin":
        return note(False, "Only an m365tool admin can do that. Nothing was changed.", base)
    conn = db()
    try:
        if act == "unexpect":
            if not MR.unexpect(conn, tid, int(mid)):
                return note(False, "That one is not marked as expected.", base)
            AUTH.audit("mailrule.unexpected", f"#{mid} in {tenant_name(tid)}", user=LOCAL.sess, ip=ip)
            return note(True, "This rule alerts again.", base)
        t = MR.expect(conn, tid, int(mid), LOCAL.sess["email"], f.get("note", ""), f.get("seen", ""))
    except ValueError as ex:
        return note(False, f"{ex} Nothing was changed.", base)
    finally:
        conn.close()
    AUTH.audit("mailrule.expected", f"{tenant_name(tid)}: {MR.describe(t)}. Note: {f.get('note', '')[:300]}", user=LOCAL.sess, ip=ip)
    return note(True, f"Marked as expected: {t['mailbox']}, {threat_label(t)}.", f"/t/{tid}/mail-threats")


def p_mail_threat(tid, mid, params):
    r = q("SELECT * FROM mail_threats WHERE tenant_id=? AND id=?", tid, int(mid)) if mid.isdigit() else []
    if not r:
        return None
    t = dict(r[0])
    T = f"/t/{tid}"
    reasons = json.loads(t["reasons"] or "[]")
    acts = json.loads(t["actions"] or "[]")
    targets = json.loads(t["targets"] or "[]")
    ext = set(json.loads(t["external"] or "[]"))
    evs = json.loads(t["events"] or "[]")
    st = (f'<span class="sev okb">Resolved</span> {when(t["resolved_at"])} · {e(t["resolved_how"])}' if t["status"] == "resolved"
          else f'<span class="sev okb">Expected</span> by {e(t["ex_by"])}, {when(t["ex_at"])}: {e(t["ex_note"])}' if t["status"] == "expected"
          else f'<span class="sev {e(t["sev"])}">Open</span>' + (
              f' <b>Changed after it was marked as expected</b> by {e(t["ex_by"])}, {when(t["ex_at"])}: {e(t["ex_note"])}' if t.get("ex_ended") else ""))
    full, read = rule_text(tid, t)
    kv = [("Status", st), ("Severity", f'<span class="sev {e(t["sev"])}">{e(t["sev"])}</span>'),
          ("Mailbox", user_link(tid, t["mailbox"]) if "@" in (t["mailbox"] or "") else e(t["mailbox"])),
          ("What", e(threat_label(t))),
          ("What it does", e("; ".join(acts)) or "—"),
          *([("Full rule", (f"<b>{len(full)} rules share this name; marking covers all of them.</b>" if len(full) > 1 else "") +
              "".join(f'<pre style="white-space:pre-wrap">{e(x)}</pre>' for x in full) + f'<span class="muted">read from Exchange {when(read)}</span>')] if full else []),
          ("Why it was flagged", '<ul class="why">' + "".join(f"<li>{e(x)}</li>" for x in reasons) + "</ul>"),
          ("Sends mail to", ", ".join(a(url(f"{T}/mail-threats", status="all"), x) + (" <b>(outside the organization)</b>" if x in ext else "")
                                      for x in targets) or "—"),
          ("Changed by", user_link(tid, t["actor"]) if "@" in (t["actor"] or "") else e(t["actor"] or "—")),
          ("From IP address", a(url(f"{T}/signins", ip=t["client_ip"].split("]")[0].strip("[")), t["client_ip"]) if t["client_ip"] else "—"),
          ("First seen", when(t["first_seen"])), ("Last change", when(t["last_seen"])),
          ("Audit records", " · ".join("hourly Exchange read" if x == "inventory" else a(f"{T}/event/{x}", f"record {i + 1}") for i, x in enumerate(evs)) or "—")]
    info = '<div class="card"><table class="kv">' + "".join(f"<tr><td>{k}</td><td>{v}</td></tr>" for k, v in kv) + "</table></div>"
    mbx = t["mailbox"] or "<mailbox>"
    name = (t["rule_name"] or "").replace('"', '`"')
    fix = {"inbox_rule": [f'Get-InboxRule -Mailbox "{mbx}" | Format-List Name,Enabled,Description',
                          f'Remove-InboxRule -Mailbox "{mbx}" -Identity "{name}"'],
           "mailbox_forward": [f'Get-Mailbox "{mbx}" | Format-List ForwardingSmtpAddress,ForwardingAddress,DeliverToMailboxAndForward',
                               f'Set-Mailbox "{mbx}" -ForwardingSmtpAddress $null -ForwardingAddress $null -DeliverToMailboxAndForward $false'],
           "transport_rule": [f'Get-TransportRule -Identity "{name}" | Format-List',
                              f'Remove-TransportRule -Identity "{name}"']}.get(t["kind"], [])
    steps = ('<div class="card"><b>What to do</b><ol>'
             '<li>Ask the mailbox owner whether they made this. If not, treat the account as compromised.</li>'
             '<li>Remove it (Exchange Online PowerShell below, or Exchange admin center / Outlook on the web &gt; Rules).</li>'
             '<li>Reset the password, revoke sessions and check the account\'s MFA methods.</li>'
             f'<li>Check the mailbox\'s recent sign-ins: {a(url(f"{T}/signins", user=t["mailbox"]), "sign-ins for " + (t["mailbox"] or ""))}.</li>'
             '<li>This page turns Resolved by itself after the audit log or the hourly Exchange read shows it is gone.</li></ol>'
             + ("<pre>" + e("\n".join(fix)) + "</pre>" if fix else "") + "</div>")
    tname = q1("SELECT name FROM tenants WHERE tenant_id=?", tid) or tid
    return page(f"Mail threat #{t['id']}", [("/", "All tenants"), (T, tname), (f"{T}/mail-threats", "Mail threats"),
                                            (None, f"#{t['id']}")], shown_note(params) + info + expect_card(tid, t) + (steps if t["status"] == "open" else ""),
                f"{threat_label(t)} on {t['mailbox']}")


# ---------------------------------------------------------------- settings (the only pages that change anything,
# and only m365tool's own config files; Email check can also save a draft in the connected mailbox)
import alerts as AL, mailsend, settings as ST

ALLOWED = {"localhost:8443", "127.0.0.1:8443"}
MSGS, MSG_LOCK = {}, threading.Lock()
EMAIL_RX = re.compile(r"^[^@\s,;<>]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
GUID_RX = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HOST_RX = re.compile(r"^[A-Za-z0-9.-]{1,253}$|^\[?[0-9A-Fa-f:.]{2,45}\]?$")


def csrf():
    """The signed-in session's own form token. With no session, a random value that matches nothing."""
    s = getattr(LOCAL, "sess", None)
    return s["csrf"] if s else secrets.token_urlsafe(32)


def note(ok, text, base="/settings"):
    k = secrets.token_urlsafe(8)
    with MSG_LOCK:
        if len(MSGS) > 50:
            MSGS.clear()
        MSGS[k] = (ok, text)
    return base + "?m=" + k


def shown_note(params):
    m = MSGS.get(params.get("m", ""))
    return f'<div class="msg {"ok" if m[0] else "bad"}">{e(m[1])}</div>' if m else ""


def hidden():
    return f'<input type="hidden" name="csrf" value="{csrf()}">'


def p_settings(params):
    c = ST.load()
    m = MSGS.get(params.get("m", ""))
    msg = f'<div class="msg {"ok" if m[0] else "bad"}">{e(m[1])}</div>' if m else ""
    st = mailsend.status()
    meth = c.get("EMAIL_METHOD") or "off"
    chans = AL.channels(c)

    def inp(k, label, hint="", typ="text", ph=""):
        if k in ST.SECRET:
            ph = "saved; leave blank to keep it" if c.get(k) else ph
            val = ""
        else:
            val = c.get(k, "")
        return (f'<label for="{k}">{e(label)} <span class="hint">{e(hint)}</span></label>'
                f'<input id="{k}" name="{k}" type="{typ}" value="{e(val)}" placeholder="{e(ph)}" autocomplete="off">')

    def radio(k, v, label, cur):
        return f'<label class="radio"><input type="radio" name="{k}" value="{v}" {"checked" if cur == v else ""}>{e(label)}</label>'

    sev = "".join(f'<option {"selected" if c.get("ALERT_MIN_SEVERITY") == x else ""}>{x}</option>' for x in ("Critical", "High", "Medium", "Low"))
    secs = "".join(f'<option value="{v}" {"selected" if c.get("SMTP_SECURITY") == v else ""}>{e(l)}</option>'
                   for v, l in (("starttls", "STARTTLS (usually port 587)"), ("tls", "TLS from the start (usually port 465)"),
                                ("none", "None (only inside a trusted network)")))
    conn_state = (f'Connected: alerts are sent from <b>{e(st.get("account"))}</b> (since {e(show(st.get("connected_at"), 16))}).'
                  if st.get("refresh_token") else "No mailbox connected yet.")
    status_line = ("Email alerts are <b>on</b> (" + ("SMTP relay" if meth == "relay" else "Microsoft 365") + ")."
                   if "email" in chans else "Email alerts are <b>off</b> or not complete yet. Alerts wait on the Alerts page until a channel works.")
    pending = q1("SELECT COUNT(*) FROM alerts WHERE notify=1 AND delivered_at IS NULL") if q1(
        "SELECT 1 FROM sqlite_master WHERE name='alerts'") else 0
    form = f'''<form class="set" method="post" action="/settings/email">{hidden()}
<div class="card">{status_line} {f"{pending} alert(s) are waiting and will be sent on the next collector run." if pending else ""}</div>
<fieldset><legend>{icon("email")}Email alerts</legend>
{radio("EMAIL_METHOD", "off", "Off", meth)}
{radio("EMAIL_METHOD", "relay", "SMTP relay or mail server (for example SMTPRelay365)", meth)}
{radio("EMAIL_METHOD", "oauth", "Microsoft 365 mailbox, signed in with Microsoft (OAuth)", meth)}
{inp("SMTP_TO", "Send alerts to", "one or more addresses, separated by commas", "text", "operator@example.com")}
<label for="sev">Send alerts at or above</label><select id="sev" name="ALERT_MIN_SEVERITY">{sev}</select>
</fieldset>
<fieldset><legend>{icon("relay")}SMTP relay settings</legend>
{inp("SMTP_HOST", "Host", "name or IP address the VM can reach")}
{inp("SMTP_PORT", "Port")}
<label for="secu">Connection security</label><select id="secu" name="SMTP_SECURITY">{secs}</select>
{inp("SMTP_USER", "User name", "leave blank if the relay does not ask for one")}
{inp("SMTP_PASSWORD", "Password", "stored on the VM's encrypted disk; never shown again", "password")}
<label class="radio"><input type="checkbox" name="SMTP_PASSWORD_CLEAR" value="1">Remove the saved password</label>
{inp("SMTP_FROM", "From address", "", "text", "m365tool@example.com")}
</fieldset>
<fieldset><legend>{icon("cloud")}Microsoft 365 (OAuth)</legend>
{inp("OAUTH_CLIENT_ID", "App (client) ID", "of the m365tool mail app registration", "text", "00000000-0000-0000-0000-000000000000")}
<p class="muted">{conn_state} Save first, then use "Sign in with Microsoft" below.</p>
</fieldset>
<button class="btn" type="submit">Save</button></form>
<form class="inline" method="post" action="/settings/email/test">{hidden()}<button class="btn sec" type="submit">Send test email</button></form>
<form class="inline" method="post" action="/settings/oauth/start">{hidden()}<button class="btn sec" type="submit">Sign in with Microsoft</button></form>
{f'<form class="inline" method="post" action="/settings/oauth/disconnect">{hidden()}<button class="btn sec" type="submit">Disconnect mailbox</button></form>' if st.get("refresh_token") else ""}
<details class="card" style="margin-top:16px"><summary><b>Setting up the Microsoft 365 option (once)</b></summary><ol>
<li>Entra admin center &gt; App registrations &gt; New registration. Name: <code>m365tool mail</code>. Supported account types:
<b>Accounts in any organizational directory</b> (so each client tenant only has to consent).</li>
<li>Redirect URI: platform <b>Public client/native (mobile &amp; desktop)</b>, value
<code>{e(mailsend.redirect_uri(c))}</code>. Register.</li>
<li>API permissions &gt; Add &gt; Microsoft Graph &gt; <b>Delegated</b>: <code>Mail.Send</code> and <code>offline_access</code>
(<code>User.Read</code> is already there). No application permissions, no secret, no certificate.</li>
<li>Copy the Application (client) ID into the field above and Save.</li>
<li>Click <b>Sign in with Microsoft</b> and sign in as the mailbox that should send the alerts (a dedicated one such as
alerts@ is best). Microsoft shows its consent page; accept it. That is the only step a client tenant needs.</li></ol>
<p class="muted">m365tool can then send only as that one mailbox. To stop it, click Disconnect here, or remove the app under
Enterprise applications in that tenant.</p></details>'''
    return page("Settings", [("/", "All tenants"), (None, "Settings")], set_tabs("") + msg + form + sophos_settings(c) + ec_settings(c) + exo_settings(),
                "Changes here affect m365tool only. m365tool never changes a tenant's users, settings or policies. It writes only to the mailbox you connect here: alert emails it sends, and Outlook drafts you ask for.")


def sophos_settings(c):
    import sophos as SO
    st = SO.status()
    has = SO.configured(c)
    if not has:
        state = '<span class="sev Info">Not set up</span> No Sophos API credential saved.'
    elif not st:
        state = '<span class="sev Medium">Not tested</span> Saved; click Test the Sophos credential.'
    elif st.get("ok"):
        ts = st.get("tenants") or []
        who = "Partner (MSP) credential" if st.get("kind") == "partner" else "Customer credential"
        names = ", ".join(t.get("name") or "?" for t in ts[:40]) + (" …" if len(ts) > 40 else "")
        state = (f'<span class="sev okb">Working</span> {who}, tested {e(ago(st["tested"]))}: it reaches {len(ts)} '
                 f'Sophos customer(s).<br><span class="muted">{e(names)}</span>')
    else:
        state = f'<span class="sev High">Not working</span> Tested {e(ago(st.get("tested")))}: {e(st.get("error"))}'
    cid = c.get("SOPHOS_CLIENT_ID", "")
    ph = "saved; leave blank to keep it" if c.get("SOPHOS_CLIENT_SECRET") else ""
    return f'''<h2>Sophos Central</h2><p class="muted">Read-only access to Sophos Central, for Sophos Email quarantine and
alerts. m365tool only ever reads from Sophos. Its requests are the sign-in, GET requests, and Sophos's quarantine
search (a POST that only searches). It never releases, deletes or claws back mail.</p>
<div class="card">{state}</div>{sophos_links(st)}
<form class="set" method="post" action="/settings/sophos">{hidden()}<fieldset><legend>{icon("sophos")}Sophos API credential</legend>
<label for="SOPHOS_CLIENT_ID">Client ID</label><input id="SOPHOS_CLIENT_ID" name="SOPHOS_CLIENT_ID" type="text" value="{e(cid)}" autocomplete="off">
<label for="SOPHOS_CLIENT_SECRET">Client secret <span class="hint">stored on the VM's encrypted disk; never shown again</span></label>
<input id="SOPHOS_CLIENT_SECRET" name="SOPHOS_CLIENT_SECRET" type="password" value="" placeholder="{e(ph)}" autocomplete="off">
</fieldset><button class="btn" type="submit">Save and test</button></form>
{f'<form class="inline" method="post" action="/settings/sophos/test">{hidden()}<button class="btn sec" type="submit">Test the Sophos credential</button></form>' if has else ""}
{f'<form class="inline" method="post" action="/settings/sophos/remove">{hidden()}<button class="btn sec" type="submit">Remove the Sophos credential</button></form>' if has else ""}
<details class="card" style="margin-top:16px"><summary><b>Creating the Sophos credential (once)</b></summary><ol>
<li>Sign in to Sophos Central Partner as a Partner Super Admin (only that role can create API credentials).</li>
<li>Settings &gt; API Credentials &gt; Add Credential. Name: <code>m365tool (read-only)</code>.
Role: <b>Service Principal ReadOnly</b>. No other role.</li>
<li>Sophos shows the client ID and secret once. Paste both above and click Save and test.</li></ol>
<p class="muted">To stop m365tool's access, delete the credential in Sophos Central, or click Remove here.</p></details>'''


def sophos_links(st):
    """Which Sophos customer each Microsoft 365 tenant is, and the last hourly copy."""
    import sophos as SO
    if not st.get("ok"):
        return ""
    ts = st.get("tenants") or []
    rows = []
    for t in q("SELECT tenant_id, name FROM tenants ORDER BY name"):
        tid = t["tenant_id"]
        lk = SO.link(con(), tid)
        cur = SO.load_map().get(tid) or "auto"
        opts = [("auto", "Match by name" + (f" (now: {lk['tenant']['name']})" if lk["how"] == "name" else " (no match)")),
                ("none", "Not a Sophos customer")] + [(x["id"], x["name"] or x["id"]) for x in ts]
        sel = (f'<select name="link_{e(tid)}">' + "".join(f'<option value="{e(v)}"{" selected" if v == cur else ""}>{e(lab)}</option>'
                                                         for v, lab in opts) + "</select>")
        lc = SO.last_copy(con(), tid)
        if not lk["tenant"]:
            copy = "—"
        elif not lc:
            copy = "Not copied yet: the next hourly run copies it"
        elif lc.get("ok"):
            nq = q1("SELECT COUNT(*) FROM sophos_quarantine WHERE tenant_id=?", tid) or 0
            copy = (f'{e(ago(lc["taken"]))}: {a(f"/t/{tid}/report/so_quarantine", f"{nq:,} quarantined message(s)")}, '
                    f'{a(f"/t/{tid}/report/so_alerts", str(lc.get("alerts", 0)) + " open alert(s)")}')
        else:
            copy = f'<span class="sev High">Failed</span> {e(ago(lc["taken"]))}: {e(str(lc.get("error"))[:200])}'
        rows.append((e(t["name"] or tid), sel, copy))
    return (f'<form class="set" method="post" action="/settings/sophos/link">{hidden()}<fieldset><legend>{icon("link")}Which Sophos customer '
            f'is each tenant</legend>' + table(["Microsoft 365 tenant", "Sophos customer", "Last copy"], rows) +
            '</fieldset><button class="btn" type="submit">Save links and copy now</button></form>')


def save_sophos_links(f):
    import sophos as SO
    ids = {x["id"] for x in SO.status().get("tenants") or []}
    m = SO.load_map()
    for t in q("SELECT tenant_id FROM tenants"):
        v = f.get("link_" + t["tenant_id"])
        if v is None:
            continue
        if v == "auto":
            m.pop(t["tenant_id"], None)
        elif v == "none" or v in ids:
            m[t["tenant_id"]] = v
        else:
            return False, "That Sophos customer is not one the credential reaches. Test the credential and try again."
    SO.save_map(m)
    done, wconn = [], db()             # the dashboard's own connection is read-only; the copy needs to write
    for t in q("SELECT tenant_id, name FROM tenants"):
        try:
            r = SO.collect(wconn, t["tenant_id"])
        except Exception:
            wconn.close()
            raise
        if r.get("linked"):
            if not r.get("ok"):
                wconn.close()
                return False, f'Links saved, but copying from Sophos failed: {r.get("error")}'
            nq = q1("SELECT COUNT(*) FROM sophos_quarantine WHERE tenant_id=?", t["tenant_id"]) or 0
            done.append(f'{t["name"]}: {nq:,} quarantined message(s) on file ({r["quarantine"] + r["post_delivery"]} '
                        f'new or updated), {r["alerts"]} open alert(s)')
    wconn.close()
    return True, "Links saved. " + ("Copied from Sophos: " + "; ".join(done) + "." if done else "No tenant is linked to Sophos.")


def save_sophos(f):
    import sophos as SO
    cid = f.get("SOPHOS_CLIENT_ID", "").strip()
    sec = f.get("SOPHOS_CLIENT_SECRET", "").strip()
    if cid and not re.match(r"^[A-Za-z0-9-]{8,80}$", cid):
        return False, "The client ID should look like 00000000-0000-0000-0000-000000000000."
    if len(sec) > 500:
        return False, "That secret is too long."
    if not cid:
        return False, "Paste the client ID."
    if not (sec or ST.load().get("SOPHOS_CLIENT_SECRET")):
        return False, "Paste the client secret."
    ST.save({"SOPHOS_CLIENT_ID": cid, "SOPHOS_CLIENT_SECRET": sec})
    SO.forget()
    return sophos_test()


def sophos_test():
    import sophos as SO
    st = SO.test(ST.load())
    if st.get("ok"):
        return True, f'Sophos credential works: it reaches {len(st.get("tenants") or [])} Sophos customer(s).'
    return False, f'Saved, but the test failed: {st.get("error")}'


def exo_settings():
    """Status and one-time setup of the Exchange rule inventory, per tenant."""
    out = ['<h2>Exchange rule inventory</h2><p class="muted">Every inbox rule (hidden ones too), mailbox forwarding and mail '
           'flow rule, read hourly with read-only Exchange access. Feeds the Mail rules reports and the mail threat alerts.</p>']
    for t in q("SELECT tenant_id, name FROM tenants ORDER BY name"):
        tid = t["tenant_id"]
        r = q("SELECT taken, ok, data FROM snapshots WHERE tenant_id=? AND kind='exo'", tid)
        d = json.loads(r[0]["data"]) if r else {}
        if r and r[0]["ok"] and d.get("mailboxes"):
            state = (f'<span class="sev okb">Working</span> last read {e(ago(r[0]["taken"]))}: {len(d["mailboxes"])} mailboxes, '
                     f'{a(f"/t/{tid}/report/mail_rules_inbox", str(len(d.get("inbox_rules") or [])) + " inbox rules")} '
                     f'({a(f"/t/{tid}/report/mail_rules_hidden", str(sum(1 for x in d.get("inbox_rules") or [] if x.get("hidden"))) + " hidden")}), '
                     f'{a(f"/t/{tid}/report/mail_rules_transport", str(len(d.get("transport_rules") or [])) + " mail flow rules")}'
                     + (f', {len(d.get("errors") or [])} read error(s)' if d.get("errors") else ""))
        elif r:
            state = f'<span class="sev High">Not working</span> last try {e(ago(r[0]["taken"]))}: {e((d.get("last_error") or "see errors")[:300])}'
        else:
            state = '<span class="sev Info">Not set up</span>'
        out.append(f'<div class="card"><b>{e(t["name"] or tid)}</b><br>{state}</div>')
    out.append('<h2>Find email: mailbox permission</h2><p class="muted">Message trace, quarantine and the audit history '
               'work with the access above. Two optional Microsoft Graph permissions on the read-only app add more:</p>')
    for t in q("SELECT tenant_id, name FROM tenants ORDER BY name"):
        try:
            perms = MT.mail_perms(t["tenant_id"])
        except Exception:
            perms = set()
        loc = '<span class="sev okb">On</span>' if MT.can_locate(perms) else '<span class="sev Info">Off</span>'
        txt = '<span class="sev okb">On</span>' if MT.can_search_text(perms) else '<span class="sev Info">Off</span>'
        cust = customer_tenants().get(t["tenant_id"])
        ask = (f'<br><a class="btn sec" href="{e(OB.consent_url(t["tenant_id"]))}" rel="noreferrer">Approve for this customer</a> '
               '<span class="muted">after step 1 below; sign in as this customer\'s Global Administrator</span>'
               if cust and cust["state"] == "active" and not MT.can_locate(perms) else "")
        out.append(f'<div class="card"><b>{e(t["name"] or t["tenant_id"])}</b><br>{loc} Where each message is now, with a link '
                   f'to open it (Mail.ReadBasic.All: folders, subjects and addresses, never the message text)<br>{txt} Search '
                   f'inside message text (Mail.Read: lets the app read every message in every mailbox){" · own tenant only" if cust else ""}{ask}</div>')
    out.append('''<details class="card"><summary><b>Turning them on</b></summary><ol>
<li><b>Customers, once for all of them:</b> in your own Entra admin center &gt; App registrations &gt; <b>m365tool reader</b> &gt;
API permissions &gt; Add a permission &gt; Microsoft Graph &gt; <b>Application permissions</b> &gt; <code>Mail.ReadBasic.All</code> &gt;
Add permissions. This changes nothing for a customer until they approve it.</li>
<li><b>Then for each customer:</b> click <b>Approve for this customer</b> above and sign in as that customer's Global Administrator.</li>
<li><b>Never add <code>Mail.Read</code> to m365tool reader.</b> It can read every message in every mailbox, and m365tool stops reading a
customer whose app holds it. Searching inside message text is for your own tenant only.</li>
<li><b>Your own tenant</b> uses its own app: add the permission there the same way, then <b>Grant admin consent</b>. <code>Mail.Read</code>
there means anyone who controls this VM could read any of your mailboxes.</li></ol></details>''')
    out.append('''<details class="card"><summary><b>Setting up the Exchange rule inventory (once per tenant)</b></summary><ol>
<li>Entra admin center &gt; App registrations &gt; the m365tool read-only app &gt; API permissions &gt; Add a permission &gt;
<b>APIs my organization uses</b> &gt; <b>Office 365 Exchange Online</b> &gt; Application permissions &gt;
<code>Exchange.ManageAsApp</code>. Then <b>Grant admin consent</b>.</li>
<li>Give the app read-only Exchange roles: on the VM, as <code>deploy</code>, run <code>tools/exo_grant_readonly.ps1</code> (it prints a code to
enter at microsoft.com/devicelogin as an admin; if the tenant blocks device codes, run it on a Windows PC with <code>-Browser</code>). It creates one custom role limited to <code>Get-InboxRule</code> and
assigns it with the built-in View-Only Recipients and View-Only Configuration roles. Nothing else changes.</li>
<li>Wait up to an hour for Exchange to apply the roles. The inventory runs hourly; this card then shows Working.</li></ol>
<p class="muted">Outlook rules marked "client only" run only in Outlook on one PC and keep some of their details there.
Exchange may list them with less detail or not at all; the ones Exchange cannot fully manage appear in the Legacy and
client-only rules report, and every change made from Outlook shows in All mail rule changes.</p></details>''')
    return "".join(out)


def save_email(f):
    up = {}
    meth = f.get("EMAIL_METHOD", "off")
    if meth not in ("off", "relay", "oauth"):
        return False, "Choose an email method."
    up["EMAIL_METHOD"] = meth
    to = [x.strip() for x in f.get("SMTP_TO", "").replace(";", ",").split(",") if x.strip()]
    bad = [x for x in to if not EMAIL_RX.match(x)]
    if bad:
        return False, f"Not an email address: {', '.join(bad)}"
    up["SMTP_TO"] = ", ".join(to)
    if f.get("ALERT_MIN_SEVERITY") in ("Critical", "High", "Medium", "Low"):
        up["ALERT_MIN_SEVERITY"] = f["ALERT_MIN_SEVERITY"]
    host = f.get("SMTP_HOST", "").strip()
    if host and not HOST_RX.match(host):
        return False, "The relay host should be a name or an IP address."
    up["SMTP_HOST"] = host
    port = f.get("SMTP_PORT", "").strip() or "587"
    if not port.isdigit() or not 0 < int(port) < 65536:
        return False, "The port should be a number such as 587."
    up["SMTP_PORT"] = port
    if f.get("SMTP_SECURITY") in ("starttls", "tls", "none"):
        up["SMTP_SECURITY"] = f["SMTP_SECURITY"]
    up["SMTP_USER"] = f.get("SMTP_USER", "").strip()
    up["SMTP_PASSWORD"] = f.get("SMTP_PASSWORD", "")
    frm = f.get("SMTP_FROM", "").strip()
    if frm and not EMAIL_RX.match(frm):
        return False, "The From address is not an email address."
    up["SMTP_FROM"] = frm
    cid = f.get("OAUTH_CLIENT_ID", "").strip()
    if cid and not GUID_RX.match(cid):
        return False, "The app (client) ID should look like 00000000-0000-0000-0000-000000000000."
    up["OAUTH_CLIENT_ID"] = cid
    clear = ["SMTP_PASSWORD"] if f.get("SMTP_PASSWORD_CLEAR") == "1" else []
    if meth == "relay" and not (host and frm and to):
        ST.save(up, clear=clear)
        return False, "Saved, but the relay needs a host, a From address and at least one recipient before it can send."
    if meth == "oauth" and not (cid and to):
        ST.save(up, clear=clear)
        return False, "Saved, but Microsoft 365 needs the app (client) ID and at least one recipient."
    ST.save(up, clear=clear)
    extra = "" if meth != "oauth" or mailsend.status().get("refresh_token") else " Now click Sign in with Microsoft."
    return True, "Settings saved." + extra


def post_route(path, f):
    """POST handlers. Each returns the address to send the browser to."""
    if path == "/ask":
        return SR.ask_post(f)
    if path == "/settings/email":
        return note(*save_email(f))
    if path == "/settings/sophos":
        return note(*save_sophos(f))
    if path == "/settings/sophos/link":
        return note(*save_sophos_links(f))
    if path == "/settings/sophos/test":
        return note(*sophos_test())
    if path == "/settings/sophos/remove":
        import sophos as SO
        ST.save({}, clear=["SOPHOS_CLIENT_ID", "SOPHOS_CLIENT_SECRET"])
        SO.forget()
        return note(True, "Sophos credential removed from m365tool. Delete it in Sophos Central too.")
    if path == "/settings/email/test":
        return note(*AL.test_email(AL.conf()))
    if path == "/settings/emailcheck":
        return note(*save_ec_settings(f))
    if path == "/settings/emailcheck/logo-remove":
        EC.remove_logo()
        return note(True, "Logo removed.") + "#emailcheck"
    m = re.fullmatch(r"/email-check/(\d{1,9})/(draft|rerun)", path)
    if m:
        return ec_action(int(m[1]), m[2], f)
    if path == "/settings/oauth/start":
        try:
            return mailsend.start(ST.load())
        except ValueError as ex:
            return note(False, str(ex))
    if path == "/settings/oauth/disconnect":
        mailsend.disconnect()
        return note(True, "Mailbox disconnected. m365tool no longer holds a token for it.")
    return None


def oauth_callback(params):
    try:
        acct = mailsend.finish(ST.load(), params)
        return note(True, f"Connected. Alerts will be sent from {acct}. Use Send test email to check.")
    except Exception as ex:
        return note(False, f"Microsoft sign-in did not complete: {ex}")


# ---------------------------------------------------------------- email check (emailcheck.py)
import emailcheck as EC

VERDICT_SEV = {"Phishing": "Critical", "Malware": "Critical", "Fraud / business email compromise": "Critical", "Scam": "High",
               "Spam": "Medium", "Marketing or bulk (legitimate sender)": "Low", "Legitimate": "okb", "Suspicious, unclear": "Medium"}
APWG = "reportphishing@apwg.org"


def ec_rows(limit=50):
    if not q1("SELECT 1 FROM sqlite_master WHERE name='email_checks'"):
        return []
    return con().execute("SELECT id, created, status, verdict, risk, confidence, subject, sender, reply_to, filename "
                         "FROM email_checks ORDER BY id DESC LIMIT ?", (limit,)).fetchall()


def vbadge(verdict, risk=None):
    if not verdict:
        return '<span class="sev Info">…</span>'
    return f'<span class="sev {VERDICT_SEV.get(verdict, "Info")}">{e(verdict)}</span>'


def p_email_check(params):
    c = ST.load()
    ai_on = __import__("analyst").conf().get("AI_ENABLED") == "1"
    svc = [("ClamAV", bool(EC.clamd_version())), ("AI analysis", ai_on), ("VirusTotal", bool(c.get("VT_API_KEY"))),
           ("Google Safe Browsing", bool(c.get("GSB_API_KEY"))), ("urlscan.io search", True), ("DNS and domain age", True),
           ("Outlook drafts", bool(mailsend.status().get("refresh_token")))]
    chips = " ".join(f'<span class="sev {"okb" if ok else "Info"}">{e(n)}</span>' for n, ok in svc)
    up = f'''<div class="card ecup">
<div id="ecdrop" class="drop" data-csrf="{csrf()}" data-max="{EC.MAX_UPLOAD}" tabindex="0" role="button" aria-label="Drop an email here or click to choose a file">
{icon("email", "i big")}<div><b>Drop the suspicious email here</b>, or click to choose it.<br>
<span class="muted">Outlook: drag the attached email (or the message itself) out of Outlook onto this box. .msg and .eml files,
any attachments included, up to {EC.MAX_UPLOAD // 1048576} MB. You can also paste a copied file with Ctrl+V.</span>
<div class="fname"></div></div></div>
<label for="ecpaste"><b>Or paste</b> <span class="hint">the Internet headers (Outlook: File &gt; Properties) and then the message text</span></label>
<textarea id="ecpaste" rows="7" spellcheck="false" placeholder="Received: from …&#10;Authentication-Results: …&#10;From: …&#10;Subject: …&#10;&#10;Message text…"></textarea>
<label for="ecreply"><b>Reply to</b> <span class="hint">the customer who asked; filled in automatically when they forwarded it as an attachment</span></label>
<input id="ecreply" type="email" placeholder="customer@example.com" autocomplete="off">
<div><button id="ecgo" class="btn" type="button">{icon("verdict")}Check this email</button></div>
<div id="ecstatus" class="msg" hidden></div>
<p class="muted">Nothing in the email is opened, displayed or clicked. Attachments are scanned in an isolated process and
deleted after scanning; the uploaded email is kept {e(c.get("EMAILCHECK_KEEP_DAYS") or "30")} days for re-checks and reporting.</p>
<p class="muted">The AI step sends the email's text, sender and links to Claude, with the recipient's side masked. It is skipped when the
email involves a customer whose AI analysis is off. Emails of customers that are not connected here are sent.</p>
<p>{chips} <a href="/settings#emailcheck">Set up</a></p></div>'''
    rows = [(a(f"/email-check/{r[0]}", when(r[1])), vbadge(r[3]) if r[2] == "done" else
             ('<span class="sev Info">running</span>' if r[2] == "running" else '<span class="sev High">failed</span>'),
             e(r[5] or ""), a(f"/email-check/{r[0]}", r[6] or r[9] or "(no subject)"), e(r[7] or ""), e(r[8] or ""))
            for r in ec_rows()]
    return page("Email check", [("/", "All tenants"), (None, "Email check")],
                shown_note(params) + up + "<h2>Earlier checks</h2>" +
                table(["Checked", "Verdict", "Confidence", "Subject", "Sender", "Reply to"], rows, "No emails checked yet."),
                "Drop in an email a customer is worried about: it is checked for malware, phishing and spam, and you get a report, "
                "the block-list steps and a reply for the customer.")


def sev_list(flags):
    if not flags:
        return '<span class="muted">none</span>'
    return "<br>".join(f'<span class="sev {e(s)}">{e(s)}</span> {e(t)}' for s, t in flags)


def ec_link_cell(l):
    out = f'<code class="url">{e(l["final"][:300])}</code>'
    if l["final"] != l["url"]:
        out += f'<br><span class="muted">wrapped by {e(", ".join(l["wrapped_by"]))}</span>'
    return out


def ec_lookup_cell(l):
    bits = []
    if l.get("vt"):
        v = l["vt"]
        bits.append(f'VirusTotal: <a href="{e(v["link"])}" rel="noreferrer">{e(v["text"])}</a>' if v.get("link") else f'VirusTotal: {e(v["text"])}')
    if l.get("vt_domain") and l["vt_domain"].get("known"):
        bits.append(f'Domain on VirusTotal: <a href="{e(l["vt_domain"]["link"])}" rel="noreferrer">{e(l["vt_domain"]["text"])}</a>')
    if l.get("gsb"):
        bits.append("Safe Browsing: " + e(", ".join(l["gsb"])))
    if l.get("urlscan"):
        bits.append(f'urlscan.io: <a href="{e(l["urlscan"]["link"])}" rel="noreferrer">{e(l["urlscan"]["text"])}</a>')
    if l.get("domain_age"):
        da = l["domain_age"]
        bits.append(f'Registered {e(da.get("registered"))} ({e(da.get("days"))} days)' + (f', {e(da["registrar"])}' if da.get("registrar") else ""))
    return "<br>".join(bits) or '<span class="muted">—</span>'


def copy_block(ident, text, label="Copy", nowrap=False):
    wrap = "" if nowrap else ' style="white-space:pre-wrap;word-break:break-word"'
    return (f'<div class="copyrow"><button class="btn sec" type="button" data-copy="{ident}">{e(label)}</button></div>'
            f'<pre id="{ident}"{wrap}>{e(text)}</pre>')


def p_ec_one(cid, params):
    d = EC.load(cid)
    if not d:
        return None
    crumbs = [("/", "All tenants"), ("/email-check", "Email check"), (None, f"Check {cid}")]
    msg = shown_note(params)
    if d["status"] == "running":
        return page("Checking the email…", crumbs, msg + f'<div class="card"><b>{e(d["stage"] or "Working")}…</b> '
                    f'This takes about 20-60 seconds (longer with VirusTotal on a free key: 4 lookups a minute). '
                    f'This page refreshes by itself.</div>', refresh=2)
    if d["status"] == "error":
        return page(f"Check {cid} failed", crumbs, msg + f'<div class="msg bad">{e(d["error"])}</div>' + ec_rerun_form(d, None))
    r = d["result"]
    h = r["headers_analysis"]
    ai = r.get("ai") or {}
    verdict, conf_, risk = d["verdict"], d["confidence"], d["risk"]
    T = f'/t/{r["tenant_id"]}' if r.get("tenant_id") else None
    out = [msg]
    out.append(f'''<div class="card verdict v-{VERDICT_SEV.get(verdict, "Info")}">
<div class="vline">{vbadge(verdict)} <span class="sev {e(risk if risk != "None" else "okb")}">Risk: {e(risk)}</span>
<span class="muted">Confidence: {e(conf_)}</span></div>
<div class="vhead">{e(ai.get("headline") or "")}</div></div>''')
    if r.get("ai_off"):
        out.append(f'<div class="msg">AI was not used: {e(r["ai_off"])}. Nothing from this email was sent to Claude; the verdict above is the '
                   f'rule-based estimate, and no customer reply was drafted.</div>')
    if r.get("ai_error"):
        out.append(f'<div class="msg bad">AI analysis did not run ({e(r["ai_error"])}); the verdict above is the rule-based estimate. '
                   f'Re-run the check once it is fixed.</div>')
    for lim in r.get("limits") or []:
        out.append(f'<div class="msg">{e(lim)}</div>')
    wr = r.get("wrapper")
    if wr and not wr.get("error"):
        out.append(f'<div class="card muted">This was forwarded as an attachment by <b>{e(r.get("reporter") or "?")}</b>; the check is of the '
                   f'attached email "{e(wr.get("attachment_name"))}"' + (f' (it had {wr["other_attached_emails"]} more attached email(s); '
                   f'drop those in separately)' if wr.get("other_attached_emails") else "") + '.</div>')
    if ai.get("summary"):
        out.append(f'<h2>What it is</h2><div class="card"><p>{e(ai["summary"])}</p>'
                   + (f'<p><b>The lure:</b> {e(ai["lure"])}</p>' if ai.get("lure") and ai["lure"].lower() != "none" else "") + "</div>")
    if ai.get("evidence"):
        cls = {"Malicious": "High", "Legitimate": "okb", "Neutral": "Info"}
        out.append("<h2>Evidence</h2><div class=\"card\">" + "<br>".join(
            f'<span class="sev {cls.get(x["direction"], "Info")}">{e(x["direction"])}</span> {e(x["point"])}' for x in ai["evidence"]) + "</div>")
    # reply to the customer
    ce = r.get("customer_email")
    drafts = d.get("drafts") or {}
    if ce:
        dr = drafts.get("reply")
        made = (f'<div class="msg ok">Draft created {e(ago(dr["created"]))}' + (" as a reply in the customer's thread" if dr.get("as_reply") else "") +
                f'. Open Outlook &gt; Drafts' + (f', or <a href="{e(dr["webLink"])}" target="_blank" rel="noreferrer">open it in Outlook on the web</a>' if dr.get("webLink") else "") +
                ".</div>") if dr else ""
        acct = mailsend.status().get("account")
        out.append(f'''<h2>{icon("email")}Reply to the customer</h2>{made}
<form class="set ecreply" method="post" action="/email-check/{cid}/draft">{hidden()}<input type="hidden" name="kind" value="reply">
<label for="rto">To</label><input id="rto" name="to" type="text" value="{e(ce["to"])}" placeholder="customer@example.com" autocomplete="off">
<label for="rsub">Subject</label><input id="rsub" name="subject" type="text" value="{e(ce["subject"])}">
<label for="rbody">Message <span class="hint">edit freely; {"your signature" + (" and logo" if EC.logo() else "") + " from Settings &gt; Email check is added under it in the draft" if (EC.signature()["html"] or EC.signature()["text"]) else "no signature is set yet (Settings &gt; Email check)"}</span></label>
<textarea id="rbody" name="body" rows="16">{e(ce["body"])}</textarea>
<button class="btn" type="submit">{icon("email")}Create Outlook draft</button>
<button class="btn sec" type="button" data-copy="rbody">Copy text</button>
<a class="btn sec" href="/email-check/{cid}/reply.eml">{icon("download")}Download .eml</a></form>
<p class="muted">{f"The draft goes into the Drafts folder of {e(acct)}; nothing is sent." if acct else "Connect a Microsoft 365 mailbox in Settings to create drafts; until then, use Copy text or Download .eml (opens in Outlook as a new message)."}</p>''')
    # what the reporter should do
    if ai.get("user_actions") or ai.get("if_interacted"):
        out.append("<h2>What the customer should do</h2><div class=\"grid2\">"
                   f'<div class="card"><b>Now</b><ul>{"".join(f"<li>{e(x)}</li>" for x in ai.get("user_actions") or [])}</ul></div>'
                   f'<div class="card"><b>If they clicked, opened it, typed a password, replied or paid</b><ul>'
                   f'{"".join(f"<li>{e(x)}</li>" for x in ai.get("if_interacted") or []) or "<li>Nothing extra: it is harmless.</li>"}</ul></div></div>')
    # block
    blocks = ai.get("block") or []
    if blocks:
        cmds = EC.block_commands(blocks, cid)
        rows = [(e(b["type"]), f'<code>{e(b["value"])}</code>', e(b["reason"]) + (f'<br><span class="muted">{e(b["note"])}</span>' if b.get("note") else ""))
                for b in blocks]
        out.append(f'''<h2>{icon("settings")}Block it in the customer's tenant</h2>
{table(["Type", "Entry", "Why"], rows)}
<div class="card"><p><b>Microsoft 365 (Tenant Allow/Block List).</b> In the customer's tenant, either open
<a href="https://security.microsoft.com/tenantAllowBlockList" target="_blank" rel="noreferrer">Microsoft Defender &gt; Email &amp; collaboration &gt;
Policies &amp; rules &gt; Threat policies &gt; Tenant Allow/Block Lists</a> and add each entry on the Domains &amp; addresses, URLs
or Files tab, or run these in Exchange Online PowerShell after <code>Connect-ExchangeOnline -UserPrincipalName admin@customer-domain</code>:</p>
{copy_block("ec-cmds", chr(10).join(cmds), "Copy commands", nowrap=True)}
<p><b>Sophos Email</b> (if the customer uses it): Sophos Central &gt; the customer &gt; Email Protection &gt; Settings or Policies &gt;
Allow/Block lists, and add the sender address or domain to the block list. m365tool is read-only toward Sophos, so this is a manual step.</p>
<p class="muted">m365tool does not change block lists: you run these yourself. Senders on free mail services and real companies are blocked by
address only, never by whole domain.</p></div>''')
    # report to authorities
    if ai.get("report_to_authorities") or verdict in ("Phishing", "Malware", "Fraud / business email compromise", "Scam"):
        rep = EC.reports_text(r)
        dap = drafts.get("apwg")
        apwg_done = (f'<span class="sev okb">Draft created</span> ' + (f'<a href="{e(dap["webLink"])}" target="_blank" rel="noreferrer">open it</a>' if dap.get("webLink") else "in Drafts")) if dap else ""
        has_orig = EC.suspect_bytes(cid) is not None
        out.append(f'''<h2>{icon("alerts")}Report it</h2><div class="card"><ol>
<li><b>Anti-Phishing Working Group (the FTC's recommended address).</b> Forward the phishing email, as an attachment, to <code>{APWG}</code>.
{f'<form class="inline" method="post" action="/email-check/{cid}/draft">{hidden()}<input type="hidden" name="kind" value="apwg"><button class="btn sec" type="submit">Create Outlook draft to APWG with the email attached</button></form> {apwg_done}' if has_orig else '<span class="muted">The uploaded original is no longer kept, so forward it from Outlook.</span>'}</li>
<li><b>FTC</b>: report it at <a href="https://reportfraud.ftc.gov/" target="_blank" rel="noreferrer">ReportFraud.ftc.gov</a> (a web form; paste the summary below).</li>
<li><b>CISA</b>: report it at <a href="https://www.cisa.gov/report" target="_blank" rel="noreferrer">cisa.gov/report</a> (paste the same summary).</li>
<li><b>Microsoft</b>: submit it in the customer's
<a href="https://security.microsoft.com/reportsubmission" target="_blank" rel="noreferrer">Defender portal &gt; Submissions &gt; Emails</a> as phishing, which also trains their filter.</li></ol>
{copy_block("ec-report", rep, "Copy summary")}</div>''')
    # admin actions
    if ai.get("admin_actions"):
        out.append("<h2>Other steps for you</h2>" + table(["Step", "Where"], [(e(x["step"]), e(x["where"])) for x in ai["admin_actions"]]))
    # sender and headers
    au = (h.get("auth") or [{}])[0] if h.get("auth") else {}
    sdi = r.get("sender_domain_info") or {}
    age = sdi.get("age") or {}
    kv = [("From", f'{e(h.get("from_name") or "")} &lt;{e(h.get("from"))}&gt;'), ("Reply-To", e(h.get("reply_to") or "—")),
          ("Return-Path", e(h.get("return_path") or "—")), ("Subject", e(h.get("subject"))), ("Date", e(show_mail_date(h.get("date")))),
          ("Message-ID", f'<code>{e(h.get("message_id"))}</code>'),
          ("Sent from", e(h.get("origin_ip") or "—") + (f' ({e(h.get("origin_country"))})' if h.get("origin_country") else "") +
           (f', HELO {e(h.get("helo"))}' if h.get("helo") else "")),
          ("Authentication", " · ".join(f'{m.upper()} <b>{e(au.get(m))}</b>' for m in ("spf", "dkim", "dmarc", "compauth") if au.get(m)) or "not in the headers"),
          ("Microsoft filter", " · ".join(f"{k} {e(v)}" for k, v in (("SCL", h.get("scl")), ("BCL", h.get("bcl")),
                                                                     ("CAT", h["forefront"].get("CAT")), ("SFV", h["forefront"].get("SFV"))) if v) or "—")]
    if sdi.get("domain"):
        kv.append(("Sender domain", f'<b>{e(sdi["domain"])}</b>' + (" (free mail provider)" if sdi.get("freemail") else
                  (f' · registered {e(age.get("registered"))} ({e(age.get("days"))} days ago)' if age else " · registration date not found") +
                  (f' · DMARC policy <b>{e(sdi.get("dmarc_policy"))}</b>' if sdi.get("dmarc_policy") else " · no DMARC record") +
                  (" · receives mail" if sdi.get("mx") else " · no MX (cannot receive mail)") +
                  (f' · VirusTotal: <a href="{e(sdi["vt"]["link"])}" rel="noreferrer">{e(sdi["vt"]["text"])}</a>' if (sdi.get("vt") or {}).get("link") else ""))))
    if r.get("trace") and T:
        kv.append(("In the mail log", f'{r["trace"]["rows"]} record(s) for {r["trace"]["recipients"]} recipient(s) in this tenant: '
                   f'{a(url(T + "/message", mid=r["trace"]["message_id"]), "open the message history (who got it, Sophos, where it is now)")}'))
    out.append(f'<h2>Sender and headers</h2>{table(["", ""], [(f"<b>{k}</b>", v) for k, v in kv])}'
               f'<div class="card"><b>Header findings</b><br>{sev_list(h["flags"])}</div>')
    # links
    lrows = [(e(l["shown"] or "") + f'<br><span class="muted">{e(l["where"])}</span>', ec_link_cell(l), sev_list(l["flags"]), ec_lookup_cell(l))
             for l in r["links"]]
    out.append(f'<h2>Links ({len(r["links"])})</h2><p class="muted">Shown as text only, never clickable here.</p>' +
               table(["Shown as", "Really goes to", "Findings", "Lookups"], lrows, "No links in this email."))
    # attachments
    arows = []
    for at in r["attachments"]:
        cl = at.get("clamav") or {}
        av = (f'<span class="sev {"Critical" if cl.get("status") == "infected" else "okb" if cl.get("status") == "clean" else "Info"}">'
              f'ClamAV {e(cl.get("status", "?"))}</span> {e(cl.get("detail", "") if cl.get("status") != "clean" else "")}')
        if at.get("vt"):
            av += f'<br>VirusTotal: ' + (f'<a href="{e(at["vt"]["link"])}" rel="noreferrer">{e(at["vt"]["text"])}</a>' if at["vt"].get("link") else e(at["vt"]["text"]))
        extra = ""
        if at.get("macros"):
            extra += "<br><b>Macros:</b> " + e("; ".join(f"{k}: {len(v)}" for k, v in at["macros"].items()))
        if at.get("archive"):
            extra += "<br><b>Inside:</b> " + e(", ".join(x["name"] + (" (locked)" if x["encrypted"] else "") for x in at["archive"][:15]))
        if at.get("notes"):
            extra += "<br><span class=\"muted\">" + e(" ".join(at["notes"])) + "</span>"
        arows.append((f'<b>{e(at["name"])}</b>' + (" <span class=\"muted\">(inline)</span>" if at.get("inline") else ""),
                      e(at.get("type") or at.get("mime")) + f'<br><span class="muted">{at["size"]:,} bytes</span>',
                      f'<code class="hash">{e(at["sha256"])}</code>', av, sev_list(at["flags"]) + extra))
    out.append(f'<h2>Attachments ({len(r["attachments"])})</h2>' +
               table(["Name", "Real type", "SHA-256", "Scanners", "Findings"], arows, "No attachments."))
    wc = r.get("clamav_whole") or {}
    out.append(f'<p class="muted">Whole file: ClamAV {e(wc.get("status"))} {e(wc.get("detail") if wc.get("status") != "clean" else "")}'
               f' · {e(r.get("clamav_version") or "")}</p>')
    # text and raw headers
    hn = r.get("html_notes") or {}
    if hn:
        out.append(f'<p class="muted">HTML: {hn.get("forms") and len(hn["forms"]) or 0} form(s), {hn.get("scripts", 0)} script(s), '
                   f'{hn.get("iframes", 0)} frame(s), {hn.get("remote_images", 0)} remote image(s) (tracking or content).</p>')
    out.append(f'<details class="card"><summary><b>Message text</b> (as plain text, never rendered)</summary><pre>{e((r.get("text") or "")[:30000])}</pre></details>')
    out.append('<details class="card"><summary><b>All headers</b></summary><pre>' +
               e("\n".join(f"{k}: {v}" for k, v in r["raw_headers"])[:60000]) + '</pre></details>')
    if wr and wr.get("text"):
        out.append(f'<details class="card"><summary><b>The customer\'s note</b> (the email they forwarded it with)</summary><pre>{e(wr["text"])}</pre></details>')
    # footer
    L = r.get("lookups") or {}
    used = ", ".join(k for k, v in (L.get("services") or {}).items() if v)
    foot = [f'Checked {e(when(d["created"]))} · file {e(d["filename"])} ({d["size"]:,} bytes)',
            f'Lookups: {e(used)}' + (f' · VirusTotal requests: {L.get("vt_used")}' if L.get("vt_used") else ""),
            (f'AI: {e(r.get("ai_model"))}, ${r.get("ai_cost") or 0:.3f} · {a(f"/email-check/{cid}/ai-sent", "exactly what was sent to the AI")} '
             f'(the customer\'s names, addresses and domain were replaced before sending)') if r.get("ai") else "AI: not used"]
    if r.get("errors"):
        foot.append("Problems: " + e("; ".join(r["errors"][:6])))
    out.append('<div class="card muted">' + "<br>".join(foot) + "</div>" + ec_rerun_form(d, r))
    return page(h.get("subject") or f"Check {cid}", crumbs, "".join(out))


def ec_rerun_form(d, r):
    wr = (r or {}).get("wrapper")
    opt = ""
    if wr or d.get("mode") == "outer":
        opt = (f'<label class="radio"><input type="radio" name="mode" value="auto" {"checked" if d.get("mode") != "outer" else ""}>Check the attached email (normal)</label>'
               f'<label class="radio"><input type="radio" name="mode" value="outer" {"checked" if d.get("mode") == "outer" else ""}>Check the outer email instead</label>')
    return (f'<form class="set" method="post" action="/email-check/{d["id"]}/rerun">{hidden()}<fieldset><legend>{icon("verdict")}Check again</legend>'
            f'{opt}<label for="rrt">Reply to</label><input id="rrt" name="reply_to" type="text" value="{e(d.get("reply_to") or "")}" autocomplete="off">'
            f'</fieldset><button class="btn sec" type="submit">Run the check again</button></form>')


def p_ec_sent(cid):
    if not q1("SELECT 1 FROM sqlite_master WHERE name='email_checks'"):
        return None
    s = q1("SELECT ai_sent FROM email_checks WHERE id=?", cid)
    if s is None:
        return None
    return page(f"Sent to the AI for check {cid}", [("/", "All tenants"), ("/email-check", "Email check"),
                                                    (f"/email-check/{cid}", f"Check {cid}"), (None, "Sent to the AI")],
                f"<p class=\"muted\">This is the exact text sent to the Claude API. user-N, domain-N, org-N, Recipient N and private-ip-N "
                f"stand for the recipient's details. The sender, links and the rest of the message were sent as they are.</p><pre>{e(s)}</pre>")


def ec_reply_eml(cid):
    import email.message
    d = EC.load(cid)
    ce = (d or {}).get("result", {}).get("customer_email") if d and d.get("result") else None
    if not ce:
        return None
    m = email.message.EmailMessage()
    if ce.get("to"):
        m["To"] = ce["to"]
    m["Subject"] = ce["subject"]
    m["X-Unsent"] = "1"              # Outlook opens it as a new, editable message
    sig = EC.signature()
    m.set_content(ce["body"] + ("\n\n" + sig["text"] if sig["text"] else ""))
    if sig["html"]:
        m.add_alternative(mailsend.text_html(ce["body"]) + '<div style="font-family:Calibri,Arial,sans-serif;font-size:11pt"><br>'
                          + sig["html"] + "</div>", subtype="html")
        htmlpart = m.get_payload()[1]
        for name, ctype, data, cid in sig["inline"]:
            mt, st = ctype.split("/")
            htmlpart.add_related(data, maintype=mt, subtype=st, cid=f"<{cid}>", filename=name)
    return bytes(m)


def ec_action(cid, what, f):
    d = EC.load(cid)
    base = f"/email-check/{cid}"
    if not d:
        return note(False, "No such check.", "/email-check")
    if what == "rerun":
        rt = (f.get("reply_to") or "").strip()
        if rt and not EMAIL_RX.match(rt):
            return note(False, "Reply to is not an email address.", base)
        mode = "outer" if f.get("mode") == "outer" else "auto"
        job(("ec", cid), lambda: EC.run(cid, rt, mode), fresh=True)
        time_ = 0
        while time_ < 20 and (EC.load(cid) or {}).get("status") != "running":
            _time.sleep(0.05)
            time_ += 1
        return base
    if d["status"] != "done":
        return note(False, "Wait for the check to finish first.", base)
    r = d["result"]
    c = ST.load()
    drafts = d.get("drafts") or {}
    try:
        if f.get("kind") == "reply":
            to = [x.strip() for x in re.split(r"[,;]", f.get("to") or "") if x.strip()]
            if not to or not all(EMAIL_RX.match(x) for x in to):
                return note(False, "Enter the customer's email address in To.", base)
            sig = EC.signature(c)
            res = mailsend.create_draft(c, (f.get("subject") or "").strip()[:250], (f.get("body") or "").replace("\r\n", "\n"), to,
                                        reply_to_message_id=r.get("wrapper_message_id") or None,
                                        signature_html=sig["html"], inline=sig["inline"])
            drafts["reply"] = {**res, "created": iso(utcnow())}
            EC.save_drafts(cid, drafts)
            return note(True, "Draft created in Outlook" + (", as a reply in the customer's conversation" if res["as_reply"] else "") +
                        ". Open your Drafts folder to review and send it.", base)
        if f.get("kind") == "apwg":
            sus = EC.suspect_bytes(cid)
            if not sus:
                return note(False, "The original is no longer stored; forward it from Outlook instead.", base)
            data, name = sus
            h = r["headers_analysis"]
            body = ("Phishing email received by a small-business client of our managed IT service, forwarded for your records.\n"
                    "The original message is attached unchanged.\n\n" + EC.reports_text(r))
            ctype = "application/vnd.ms-outlook" if name.endswith(".msg") else "message/rfc822"
            res = mailsend.create_draft(c, f"Phishing: {h.get('subject') or '(no subject)'}"[:250], body, [APWG], [(name, ctype, data)])
            drafts["apwg"] = {**res, "created": iso(utcnow())}
            EC.save_drafts(cid, drafts)
            msg = "Draft to APWG created with the phishing email attached. Review and send it from Outlook."
            if len(data) > 3_000_000:
                msg = "Draft to APWG created, but the email is over 3 MB so it was not attached: attach it in Outlook before sending."
            return note(True, msg, base)
    except Exception as ex:
        return note(False, str(ex), base)
    return note(False, "Unknown action.", base)


def ec_settings(c):
    st = mailsend.status()
    sig = (c.get("EMAILCHECK_SIGNATURE") or "").replace("\\n", "\n")
    lg = EC.logo()
    lw = int(c.get("EMAILCHECK_LOGO_WIDTH") or 200)
    sg = EC.signature(c)
    preview = sg["html"].replace(f'cid:{EC.LOGO_CID}', "/settings/emailcheck/logo-image")

    def key(k, label, hint):
        ph = "saved; leave blank to keep it" if c.get(k) else ""
        return (f'<label for="{k}">{e(label)} <span class="hint">{e(hint)}</span></label>'
                f'<input id="{k}" name="{k}" type="password" value="" placeholder="{e(ph)}" autocomplete="off">'
                f'<label class="radio"><input type="checkbox" name="{k}_CLEAR" value="1">Remove the saved key</label>')
    return f'''<h2 id="emailcheck">Email check</h2><p class="muted">Keys for the lookups used by {a("/email-check", "Email check")}.
Each is optional: without one, that lookup is skipped. Only the file's SHA-256, link addresses and domain names are sent to
these services; m365tool never uploads a file or submits a link for scanning.</p>
<form class="set" method="post" action="/settings/emailcheck">{hidden()}
<fieldset><legend>{icon("verdict")}Lookup services</legend>
{key("VT_API_KEY", "VirusTotal API key", "free key: 4 lookups a minute, 500 a day")}
{key("GSB_API_KEY", "Google Safe Browsing API key", "free; Google limits the free API to non-commercial use, so plan for Web Risk later")}
{key("URLSCAN_API_KEY", "urlscan.io API key", "optional: search works without one, at a lower rate")}
</fieldset>
<fieldset><legend>{icon("email")}Signature for customer replies</legend>
<p class="muted">Added under every reply draft. Use the HTML box for a signature like the one in your Outlook (fonts, colours,
links, your logo); the plain-text box is used for Copy text and as a fallback. Leave the HTML box empty to use the plain text.</p>
<label for="EMAILCHECK_SIGNATURE_HTML">HTML signature <span class="hint">paste HTML, or the whole .htm file Outlook keeps for your signature (see below); scripts and anything that could run are removed, and pictures must be on an https:// address or be your uploaded logo</span></label>
<textarea id="EMAILCHECK_SIGNATURE_HTML" name="EMAILCHECK_SIGNATURE_HTML" rows="8" spellcheck="false">{e(EC.signature_html_source())}</textarea>
<label for="EMAILCHECK_SIGNATURE">Plain-text signature</label>
<textarea id="EMAILCHECK_SIGNATURE" name="EMAILCHECK_SIGNATURE" rows="4">{e(sig)}</textarea>
<label>Logo <span class="hint">PNG, JPG or GIF up to 1 MB; embedded in the email, so it shows even when pictures are blocked</span></label>
<div class="siglogo">{'<img src="/settings/emailcheck/logo-image" alt="your logo" style="max-width:' + str(lw) + 'px">' if lg else '<span class="muted">No logo uploaded.</span>'}
<button class="btn sec" type="button" id="siglogobtn" data-csrf="{csrf()}">{icon("download")}{"Replace logo" if lg else "Upload logo"}</button>
{f'<button class="btn sec" type="submit" form="siglogorm">Remove logo</button>' if lg else ""}<span id="siglogomsg" class="muted"></span></div>
<label for="EMAILCHECK_LOGO_WIDTH">Logo width in pixels <span class="hint">used when the logo is placed under the signature; an HTML signature can also place it with &lt;img src="cid:siglogo"&gt;</span></label>
<input id="EMAILCHECK_LOGO_WIDTH" name="EMAILCHECK_LOGO_WIDTH" type="text" value="{e(str(lw))}">
<label for="EMAILCHECK_KEEP_DAYS">Keep uploaded emails for (days) <span class="hint">results stay; the original file is deleted after this</span></label>
<input id="EMAILCHECK_KEEP_DAYS" name="EMAILCHECK_KEEP_DAYS" type="text" value="{e(c.get("EMAILCHECK_KEEP_DAYS") or "30")}">
<p class="muted">Outlook drafts are created in the mailbox connected above ({e(st.get("account") or "none connected")}).</p>
</fieldset><button class="btn" type="submit">Save</button></form>
<form id="siglogorm" class="inline" method="post" action="/settings/emailcheck/logo-remove">{hidden()}</form>
<div class="card"><b>Signature preview</b> <span class="muted">(as it will appear under a reply; pictures from web addresses are not shown here but will be in Outlook)</span>
<div class="sigprev">{preview or '<span class="muted">No signature set.</span>'}</div></div>
<details class="card"><summary><b>Getting the keys, and allowing Outlook drafts (once)</b></summary><ol>
<li><b>VirusTotal</b>: sign up at virustotal.com, then your profile menu &gt; API key. Copy it into the field above.</li>
<li><b>Google Safe Browsing</b>: in Google Cloud console create a project, enable the "Safe Browsing API", then APIs &amp; Services &gt;
Credentials &gt; Create credentials &gt; API key. Restrict the key to the Safe Browsing API.</li>
<li><b>urlscan.io</b> (optional): sign up, then Settings &amp; API &gt; API keys.</li>
<li><b>Your Outlook signature</b>: in Windows, open <code>%APPDATA%\\Microsoft\\Signatures</code> (paste that into File Explorer's
address bar). Open your signature's <code>.htm</code> file in Notepad, select all, copy, and paste it into the HTML box. Upload the logo
from the folder next to it (named like <code>YourSignature_files</code>, usually <code>image001.png</code>); its place in the signature
is kept. New Outlook keeps signatures online instead: there, type or paste the text and upload the logo.</li>
<li><b>Outlook drafts</b>: Entra admin center &gt; App registrations &gt; <b>m365tool mail</b> &gt; API permissions &gt; Add a permission &gt;
Microsoft Graph &gt; <b>Delegated</b> &gt; <code>Mail.ReadWrite</code> &gt; Add, then <b>Grant admin consent</b>. Do not add it to the read-only app.</li></ol></details>'''


def save_ec_settings(f):
    up, clear = {}, []
    for k in ("VT_API_KEY", "GSB_API_KEY", "URLSCAN_API_KEY"):
        v = (f.get(k) or "").strip()
        if v and not re.fullmatch(r"[A-Za-z0-9_\-.]{16,200}", v):
            return False, f"That {ST.FIELDS[[x[0] for x in ST.FIELDS].index(k)][1]} does not look like a key."
        up[k] = v
        if f.get(k + "_CLEAR") == "1":
            clear.append(k)
    days = (f.get("EMAILCHECK_KEEP_DAYS") or "30").strip()
    if not days.isdigit() or not 1 <= int(days) <= 365:
        return False, "Keep uploaded emails for: a number of days from 1 to 365."
    up["EMAILCHECK_KEEP_DAYS"] = days
    up["EMAILCHECK_SIGNATURE"] = (f.get("EMAILCHECK_SIGNATURE") or "").replace("\r\n", "\n").strip().replace("\n", "\\n")[:1000]
    lw = (f.get("EMAILCHECK_LOGO_WIDTH") or "200").strip()
    if not lw.isdigit() or not 40 <= int(lw) <= 800:
        return False, "Logo width: a number of pixels from 40 to 800."
    up["EMAILCHECK_LOGO_WIDTH"] = lw
    if "EMAILCHECK_SIGNATURE_HTML" in f:
        EC.save_signature_html(f.get("EMAILCHECK_SIGNATURE_HTML") or "")
    ST.save(up, clear=clear)
    return True, "Email check settings saved."


def ec_upload(handler, n):
    """POST /email-check/upload: raw file bytes from the drop box. Returns JSON."""
    if not hmac.compare_digest(handler.headers.get("X-CSRF") or "", csrf()):
        return 403, {"error": "The page was out of date (the dashboard restarted). Reload it and try again."}
    if n <= 0 or n > EC.MAX_UPLOAD:
        return 413, {"error": f"Too big: the limit is {EC.MAX_UPLOAD // 1048576} MB." if n > 0 else "Nothing was uploaded."}
    raw = handler.rfile.read(n)
    name = urllib.parse.unquote(handler.headers.get("X-Filename") or "upload")[:200]
    name = re.sub(r"[\x00-\x1f/\\]", "_", name) or "upload"
    rt = (handler.headers.get("X-Reply-To") or "").strip()
    if rt and not EMAIL_RX.match(rt):
        return 400, {"error": "Reply to is not an email address."}
    try:
        EC.prune()
    except Exception:
        pass
    cid = EC.new_check(raw, name, rt)
    job(("ec", cid), lambda: EC.run(cid))
    return 200, {"id": cid}



# ---------------------------------------------------------------- Settings > Users and Settings > Tenants (admins only)
import exosetup as XS, onboard as OB, users as US
from m365lib import ai_allowed, customer_tenants

SET = "/settings"


def set_tabs(on):
    items = [("", "General", "settings"), ("/users", "Users", "users"), ("/tenants", "Tenants", "tenants")]
    return '<nav class="tabs">' + "".join(
        f'<a class="{"on" if k == on else ""}" href="{SET}{k}">{icon(i)}{e(v)}</a>' for k, v, i in items) + "</nav>"


def btn(action, label, cls="sec", **fields):
    """A one-button form."""
    return (f'<form class="inline" method="post" action="{e(action)}">{hidden()}'
            + "".join(f'<input type="hidden" name="{e(k)}" value="{e(v)}">' for k, v in fields.items())
            + f'<button class="btn {cls}" type="submit">{e(label)}</button></form>')


def role_select(cur="tech"):
    return ('<select name="role" aria-label="Role">' + "".join(
        f'<option value="{r}"{" selected" if r == cur else ""}>{AUTH.ROLE_NAMES[r]}</option>' for r in ("tech", "admin")) + "</select>")


def p_set_users(params):
    crumbs = [("/", "All tenants"), (SET, "Settings"), (None, "Users")]
    me, now, find = LOCAL.sess, _time.time(), (params.get("q") or "").strip()[:100]
    rows = []
    people = AUTH.db().execute("SELECT u.*, (SELECT COUNT(*) FROM sessions s WHERE s.user_id=u.id AND s.ended IS NULL AND s.last_seen>? "
                               "AND s.created>?) AS open FROM users u ORDER BY role, name", (now - AUTH.IDLE, now - AUTH.MAX_AGE)).fetchall()
    for u in people:
        U = f"{SET}/users/{u['id']}"
        mine = u["id"] == me["id"]
        acts = '<span class="muted">You</span>' if mine else (
            f'<form class="inline" method="post" action="{U}/role">{hidden()}{role_select(u["role"])} '
            f'<button class="btn sec" type="submit">Change role</button></form>'
            + (btn(f"{U}/end", "End sessions") if u["open"] else "") + a(f"{U}/remove", "Remove…"))
        who = f"/t/{u['tenant_id']}/user/{u['object_id']}"
        rows.append((a(who, u["name"] or u["email"]) + f'<div class="muted">{e(u["email"])}</div>',
                     e(AUTH.ROLE_NAMES.get(u["role"], u["role"])), when(u["last_signin"]) if u["last_signin"] else "never",
                     str(u["open"]), when(u["added"]) + f'<div class="muted">by {e(u["added_by"])}</div>', acts))
    out = shown_note(params) + set_tabs("/users") + table(["Person", "Role", "Last sign-in", "Signed in now#", "Added", ""], rows)
    out += (f'<h2>Add someone</h2><form class="rfind" method="get" action="{SET}/users"><input type="text" name="q" value="{e(find)}" '
            f'placeholder="Name or email address" aria-label="Name or email address" maxlength="100"><button class="btn" style="margin:0" type="submit">'
            f'{icon("search")}Search</button></form>')
    if find:
        try:
            hits, n = US.search(find)
            have = {u["object_id"] for u in people}
            hr = []
            for h in hits:
                no = "Already a user" if h["id"] in have else US.why_not(h)
                hr.append((e(h.get("displayName")), e(h.get("userPrincipalName")), f'<span class="muted">{e(no)}</span>' if no else
                           f'<form class="inline" method="post" action="{SET}/users/add">{hidden()}<input type="hidden" name="oid" value="{e(h["id"])}">'
                           f'{role_select()} <button class="btn" type="submit" style="margin-top:0">Add</button></form>'))
            out += table(["Name", "Sign-in name", ""], hr, "Nobody matches. New accounts show up within an hour; type the full email address to look now.")
            if n > len(hits):
                out += f'<p class="muted">{n} people match; the first {len(hits)} are shown.</p>'
        except US.Problem as ex:
            out += f'<div class="msg bad">{e(str(ex))}</div>'
    out += ('<p class="muted"><b>Tech:</b> every tenant, findings, reports, Find email and Email check. <b>Admin:</b> the same, plus Settings, '
            'users and connecting tenants. New people just open the dashboard and sign in with Microsoft.</p>')
    log = AUTH.db().execute("SELECT * FROM audit WHERE action LIKE 'user.%' OR action LIKE 'signin%' OR action LIKE 'emergency%' OR action LIKE 'setup%' "
                            "OR action LIKE 'sessions%' ORDER BY id DESC LIMIT 25").fetchall()
    out += "<h2>Recent sign-ins and user changes</h2>" + table(["Time", "Who", "What", "Detail"], [
        (when(r["at"]), e(r["email"] or "—"), e(r["action"]), e(r["detail"])) for r in log])
    return page("Users", crumbs, out, "Who can sign in to m365tool. Nothing here changes Entra.")


def p_set_user_remove(uid):
    try:
        u = US.get(int(uid))
    except US.Problem:
        return None
    return page("Remove user", [("/", "All tenants"), (SET, "Settings"), (f"{SET}/users", "Users"), (None, "Remove")],
                f'<div class="card"><p>Remove <b>{e(u["name"] or u["email"])}</b> ({e(u["email"])}) from m365tool? They are signed out at once. '
                f'Their Microsoft account is not touched, and the audit log keeps their history.</p>'
                + btn(f"{SET}/users/{u['id']}/remove", "Remove", "") + f'<a class="btn sec" href="{SET}/users">Cancel</a></div>')


STATE = {"pending": ("Info", "Not started"), "active": ("okb", "Connected"), "off": ("Medium", "Disconnected")}


def p_set_tenants(params):
    OB.refresh_names(con())
    crumbs = [("/", "All tenants"), (SET, "Settings"), (None, "Tenants")]
    out = shown_note(params) + set_tabs("/tenants")
    rows = []
    own = ST_primary()
    if own:
        rows.append((a(f"/t/{own}", tenant_name(own)), '<span class="sev okb">Connected</span>', "Your own tenant", "On", "On", ""))
    for tid, t in sorted(customer_tenants().items(), key=lambda x: (x[1].get("name") or x[1].get("typed") or "").lower()):
        c, lab = STATE.get(t["state"], ("Info", t["state"]))
        T = f"{SET}/tenants/{tid}"
        rows.append((a(T, t.get("name") or t.get("typed") or tid), f'<span class="sev {c}">{lab}</span>', e(", ".join((t.get("domains") or [])[:3])),
                     "On" if t.get("exchange") else "Off", "On" if t.get("ai") else "Off", a(T, "Open ›")))
    out += table(["Tenant", "Status", "Domains", "Exchange reading", "AI analysis", ""], rows)
    if OB.ready():
        out += (f'<h2>Connect a customer</h2><div class="card"><form class="set" method="post" action="{SET}/tenants/add">{hidden()}'
                f'<label for="who">Customer\'s domain or tenant ID</label><input type="text" id="who" name="who" placeholder="contoso.com" maxlength="253">'
                f'<button class="btn" type="submit">Next</button></form><p class="muted">Nothing is collected until you check the connection and click Start. '
                f'Have the customer\'s written agreement first: m365tool will hold their sign-in and audit logs.</p></div>')
    out += reader_setup() + setup_app_section()
    return page("Tenants", crumbs, out, "Every tenant m365tool reads. It never changes a tenant's users, settings or policies; the one exception is the Exchange setup button, which an admin of that tenant signs in for. Alert emails and Outlook drafts use only the mailbox connected under General.",
                refresh=4 if own and exo_running(own) else None)


def ST_primary():
    from m365lib import primary_env
    return primary_env().get("TENANT_ID")


def reader_setup():
    done = OB.ready()
    rid = OB.reader_id()
    cert = (f'<a href="{SET}/tenants/cert">m365tool-reader.cer</a>' if os.path.exists(OB.CRT) else
            'the certificate (first run <code>onboard.py make-cert</code> on the server)')
    form = (f'<form class="set" method="post" action="{SET}/tenants/app">{hidden()}<label for="cid">Application (client) ID</label>'
            f'<input type="text" id="cid" name="cid" value="{e(rid)}" placeholder="00000000-0000-0000-0000-000000000000">'
            f'<button class="btn{" sec" if done else ""}" type="submit">Save</button></form>')
    steps = f"""<p>Customers approve one app, <b>m365tool reader</b>, which lives in your tenant. You make it once; after that each customer is one link.</p><ol>
<li>Entra admin center &gt; <b>App registrations</b> &gt; <b>New registration</b>. Name: <code>m365tool reader</code>.
Supported account types: <b>Multiple Entra ID tenants</b> (older wording: "Accounts in any organizational directory").</li>
<li>Redirect URI: platform <b>Web</b>, then paste this and click <b>Register</b>.{copy_block("ruri", OB.REDIRECT_URI)}</li>
<li><b>Certificates &amp; secrets</b> &gt; <b>Certificates</b> &gt; <b>Upload certificate</b>: {cert}. It is the public half; the key stays on this server.
Do not add a client secret.</li>
<li><b>Manifest</b> &gt; Microsoft Graph App Manifest: replace the whole <code>requiredResourceAccess</code> value (from its <code>[</code> to its
<code>]</code>) with this, then <b>Save</b>. It is the read-only permission list below.{copy_block("rra", OB.manifest(), nowrap=True)}</li>
<li><b>Overview</b>: copy the <b>Application (client) ID</b> into this box and Save.</li></ol>{form}
<p class="muted">Tip: Microsoft shows customers "unverified" next to an app until its publisher is verified (free, needs a Microsoft partner ID).
Some tenants block unverified apps for ordinary users, but a Global Administrator can still approve one.</p>"""
    perms = table(["Permission", "API", "What it reads"], [(f"<code>{e(p)}</code>", e(api), e(OB.MEANING[p])) for api, (_, _, ps) in OB.APIS.items() for p in ps])
    head = "Reader app (set up)" if done else "First: make the reader app (once)"
    return (f'<h2>{head}</h2><details class="card"{"" if done else " open"}><summary><b>{"Show the setup steps" if done else "Steps, about 5 minutes"}</b></summary>{steps}</details>'
            f'<details class="card"><summary><b>What customers approve</b></summary>{perms}<p class="muted">m365tool checks the permissions Microsoft really granted, '
            f'and refuses to connect if the app holds any other permission or an admin role.</p></details>')


EXO_CHANGES = """<ul><li>Registers m365tool's read-only app in Exchange.</li>
<li>Creates one custom role, <b>m365tool Inbox Rule Reader</b>, that can only read inbox rules.</li>
<li>Gives the app that role plus Microsoft's <b>View-Only Recipients</b> and <b>View-Only Configuration</b>.</li></ul>
<p>Nothing else is changed: no mailbox, user, rule or policy.</p>"""


def exo_run_box(tid):
    """Progress or result of the last setup run for this tenant (kept in memory until the dashboard restarts)."""
    j = XS.job(tid)
    if not j:
        return ""
    steps = "".join(f"<li>{e(s)}</li>" for s in j["lines"])
    steps = f"<ul>{steps}</ul>" if steps else ""
    if j["state"] == "running":
        return (f'<div class="card"><b>{"Checking" if j["check"] else "Setting up"}…</b> {int(_time.time() - j["started"])}s so far. This takes a few minutes and '
                f'keeps going if you leave this page. It refreshes by itself.{steps}</div>')
    if j["error"]:
        return f'<div class="msg bad">Exchange {"check" if j["check"] else "setup"} did not finish: {e(j["error"])}</div>' + (f'<div class="card">{steps}</div>' if steps else "")
    return (f'<div class="msg ok">{"The sign-in works. Nothing was changed." if j["check"] else "Exchange reading is set up and on."}</div><div class="card">{steps}'
            + ("" if j["check"] else "<p>Exchange can take up to an hour to apply the roles. Reading starts by itself with the hourly run after that.</p>"
               "<p>The setup app is no longer needed in this tenant. To remove it, their admin opens Entra &gt; Enterprise applications &gt; "
               "<b>m365tool setup</b> &gt; Properties &gt; Delete. Leave <b>m365tool reader</b>.</p>") + "</div>")


def exo_running(tid):
    return (XS.job(tid) or {}).get("state") == "running"


def setup_app_section():
    cid, own = XS.app_id(), ST_primary()
    form = (f'<form class="set" method="post" action="{SET}/tenants/setup-app">{hidden()}<label for="scid">Application (client) ID</label>'
            f'<input type="text" id="scid" name="cid" value="{e(cid)}" placeholder="00000000-0000-0000-0000-000000000000">'
            f'<button class="btn{" sec" if cid else ""}" type="submit">Save</button></form>')
    steps = f"""<p>This separate app is used once per customer, to give the read-only app its Exchange roles. It works only while an admin of that
customer is signed in for it, and m365tool keeps no sign-in afterwards.</p><ol>
<li>Entra admin center &gt; <b>App registrations</b> &gt; <b>New registration</b>. Name: <code>m365tool setup</code>. Supported account types:
<b>Multiple Entra ID tenants</b>.</li>
<li>Redirect URI: platform <b>Public client/native (mobile &amp; desktop)</b>, not Web. Paste this and click <b>Register</b>.{copy_block("suri", XS.REDIRECT_URI)}</li>
<li><b>Manifest</b> &gt; Microsoft Graph App Manifest: replace the whole <code>requiredResourceAccess</code> value with this, then <b>Save</b>.
It is one permission: Office 365 Exchange Online, delegated <code>Exchange.Manage</code>.{copy_block("srra", XS.manifest(), nowrap=True)}</li>
<li><b>Overview</b>: copy the <b>Application (client) ID</b> into this box and Save. No certificate or secret is needed.</li></ol>{form}"""
    test = ""
    if cid and own:
        test = ('<div class="card"><p><b>Test it on your own tenant.</b> Sign in with your Global Administrator account. It signs in to Exchange, looks, and changes nothing.</p>'
                + ("" if exo_running(own) else btn(f"{SET}/tenants/setup-test", "Test the sign-in")) + f"</div>{exo_run_box(own)}")
    return (f'<h2>Exchange setup app {"(set up)" if cid else "(once)"}</h2><details class="card"{"" if cid else " open"}><summary><b>'
            f'{"Show the setup steps" if cid else "Steps, about 5 minutes"}</b></summary>{steps}</details>{test}')


def exo_card(tid, t, T):
    on, ready = t.get("exchange"), bool(XS.app_id())
    snap_ = q1("SELECT ok FROM snapshots WHERE tenant_id=? AND kind='exo'", tid) if q1("SELECT 1 FROM sqlite_master WHERE name='snapshots'") else None
    out = (f'<h2>Exchange reading: {"on" if on else "off"}</h2>{exo_run_box(tid)}<div class="card"><p>Adds inbox rules, forwarding, mail flow rules and Find email.'
           + (" " + ('<span class="sev okb">Working</span>' if snap_ else '<span class="sev Medium">Not reading yet</span> The last hourly run could not read Exchange, or it has not run yet. '
                     'New roles take up to an hour; if it stays this way, run the setup.') if on else "") + "</p>")
    if exo_running(tid):
        return out + "</div>"
    if not (on and snap_):
        cmd = (f"pwsh /srv/m365tool/app/tools/exo_grant_readonly.ps1 -AppId {t['client_id']} -ServicePrincipalId {t.get('sp_id')} -Organization {t.get('initial')}")
        out += (f'<p><b>What the setup changes in this tenant, once:</b></p>{EXO_CHANGES}'
                + (btn(f"{T}/exo-setup", "Set up Exchange reading", "") + '<p class="muted">Opens Microsoft\'s sign-in. Sign in as a <b>Global Administrator of this customer</b>, not your own. '
                   'Microsoft asks to approve <b>m365tool setup</b>: leave "Consent on behalf of your organization" unticked, so it works for that admin only.</p>' if ready else
                   f'<p>To do this with one button, first {a(f"{SET}/tenants", "make the Exchange setup app")} (once).</p>')
                + f'<details><summary><b>Or run the script by hand</b></summary><ol><li>On the server, signed in as <code>deploy</code>, run this. It prints a code; the customer\'s admin enters it at '
                f'microsoft.com/devicelogin.{copy_block("exo", cmd)}If Microsoft refuses with error 53003, the customer blocks device codes. Leave that policy on: use the button, or copy the script '
                'to a Windows PC with the Exchange Online module and add <code>-Browser</code>.</li><li>Then turn reading on here. Exchange can take up to an hour to apply it.</li></ol></details>')
    return out + (btn(f"{T}/option", "Turn Exchange reading off", name="exchange", value="0") if on else
                  btn(f"{T}/option", "Turn on without setup", name="exchange", value="1")) + "</div>"


def p_set_tenant(tid, params):
    OB.refresh_names(con())
    t = customer_tenants().get(tid)
    if not t:
        return None
    T = f"{SET}/tenants/{tid}"
    name = t.get("name") or t.get("typed") or tid
    c, lab = STATE.get(t["state"], ("Info", t["state"]))
    out = shown_note(params) + set_tabs("/tenants")
    ok = '<span class="sev okb">Done</span> '
    chk = t.get("checked")
    if chk:
        facts = table(["", ""], [("Name", e(name)), ("Domains", e(", ".join(t.get("domains") or []))), ("Tenant ID", f"<code>{tid}</code>"),
                                 ("Entra ID P1", "Yes" if t.get("premium") else "No: Microsoft gives no sign-in log, last sign-in dates or MFA report for this tenant. "
                                  "The audit log, admin roles, Conditional Access, licenses and Secure Score still work."), ("Checked", when(chk))])
    if t["state"] == "active":
        out += (f'<div class="card"><span class="sev okb">Connected</span> since {when(t.get("started"))}. {a(f"/t/{tid}", "Open the tenant ›")} '
                f'<span class="muted">The first data shows up within about 15 minutes of starting.</span></div>{facts if chk else ""}')
        out += btn(f"{T}/check", "Check the connection again")
        out += exo_card(tid, t, T)
        out += (f'<h2>AI analysis: {"on" if t.get("ai") else "off"}</h2><div class="card"><p>Sends new findings to Claude for an explanation. ' + AI_SENDS +
                ' Each finding page has a preview of the exact text.</p><p>Also lets <b>Email check</b> use Claude for this customer\'s emails: there the sender, links and '
                'message text are sent as they are, and only the recipient\'s side is masked.</p><p>Turn it on only if your agreement with this customer allows it.</p>'
                + (btn(f"{T}/option", "Turn AI analysis off", name="ai", value="0") if t.get("ai") else btn(f"{T}/option", "Turn AI analysis on", name="ai", value="1")) + "</div>")
        out += (f'<h2>Disconnect</h2><details class="card"><summary><b>Stop reading this tenant</b></summary><p>Collection stops on the next run. The data already here is kept. '
                'To end the access itself, the customer deletes <b>m365tool reader</b> under Entra &gt; Enterprise applications.</p>' + btn(f"{T}/disconnect", "Disconnect") + "</details>")
    else:
        link = OB.consent_url(tid)
        out += (f'<h2>1. The customer approves</h2><div class="card">{ok if chk else ""}<p>A <b>Global Administrator of this customer</b> opens this link, signs in and clicks Accept. '
                f'Microsoft lists exactly what the app can read.</p>{copy_block("clink", link, "Copy link")}'
                f'<p><a class="btn sec" href="{e(link)}" rel="noreferrer">Open it here</a></p><p class="muted">Open it here if you hold their admin account. If you send the link instead, their browser '
                'ends on a page that will not load (it points at this server); the approval still counts. Tell them to expect that.</p></div>')
        out += (f'<h2>2. Check the connection</h2><div class="card">{ok if chk else ""}<p>Reads the tenant\'s name, tests each permission, and makes sure the app has only read permissions and no Entra admin role that can make changes.</p>'
                + btn(f"{T}/check", "Check again" if chk else "Check now", "sec" if chk else "") + "</div>" + (facts if chk else ""))
        out += '<h2>3. Start</h2><div class="card">' + (
            f'<p>Is <b>{e(name)}</b> the right customer? Starting turns on Microsoft\'s audit feed for m365tool and begins collecting: up to 7 days back, then every 15 minutes.</p>'
            f'<form method="post" action="{T}/start">{hidden()}<label class="radio"><input type="checkbox" name="agree" value="1" required> {e(name)} has agreed in writing to this monitoring</label>'
            '<button class="btn" type="submit">Start collecting</button></form>' if chk else '<p class="muted">Check the connection first.</p>') + "</div>"
        out += '<h2>4. Optional</h2><div class="card muted">Exchange reading and AI analysis are both off at first. You can turn each on here after starting.</div>'
        if t["state"] == "pending":
            out += btn(f"{T}/forget", "Remove from the list")
    return page(name, [("/", "All tenants"), (SET, "Settings"), (f"{SET}/tenants", "Tenants"), (None, name)], out,
                f'<span class="sev {c}">{lab}</span>', refresh=4 if exo_running(tid) else None)


def admin_post(path, f, ip):
    """POST handlers for Users and Tenants. The caller has checked: signed in, admin, same site, form token."""
    me = LOCAL.sess
    who = {"user": me, "ip": ip}
    base = f"{SET}/users" if path.startswith(f"{SET}/users") else f"{SET}/tenants"
    try:
        if path == f"{SET}/users/add":
            u = US.add(f.get("oid", ""), f.get("role", ""), me["email"], **who)
            return note(True, f"{u.get('displayName')} is now {AUTH.ROLE_NAMES[f['role']]}. They can sign in at the dashboard with Microsoft.", base)
        m = re.fullmatch(rf"{SET}/users/(\d{{1,9}})/(role|remove|end)", path)
        if m:
            uid = int(m[1])
            if uid == me["id"]:
                raise US.Problem("You cannot change your own access. Ask another admin.")
            if m[2] == "role":
                r = US.set_role(uid, f.get("role", ""), **who)
                return note(True, f"{r['name'] or r['email']} is now {AUTH.ROLE_NAMES[f['role']]}.", base)
            if m[2] == "remove":
                r, n = US.remove(uid, **who)
                return note(True, f"{r['name'] or r['email']} was removed and signed out.", base)
            r = US.get(uid)
            n = AUTH.end_all(uid)
            AUTH.audit("sessions.end", f"{r['email']}: {n} ended", **who)
            return note(True, f"Ended {n} session(s) for {r['name'] or r['email']}.", base)
        if path == f"{SET}/tenants/app":
            cid = OB.save_reader(f.get("cid", ""))
            AUTH.audit("tenant.app", f"reader app set to {cid}", **who)
            return note(True, "Saved. You can connect customers now." if OB.ready() else "Saved, but the server has no reader certificate yet.", base)
        if path == f"{SET}/tenants/setup-app":
            cid = XS.save_app(f.get("cid", ""))
            AUTH.audit("tenant.app", f"Exchange setup app set to {cid}", **who)
            return note(True, "Saved. Test the sign-in on your own tenant next.", base)
        if path == f"{SET}/tenants/setup-test":
            own = ST_primary() or ""
            import exo
            return XS.begin(own, me, exo.initial_domain(con(), own))
        if path == f"{SET}/tenants/add":
            new = OB.add(f.get("who", ""), me["email"])
            AUTH.audit("tenant.add", f"{f.get('who', '').strip()[:253]} ({new})", **who)
            return f"{base}/{new}"
        m = re.fullmatch(rf"{SET}/tenants/([0-9a-f-]{{36}})/(check|start|option|disconnect|forget|exo-setup)", path)
        if m and m[1] in customer_tenants():
            tid, act = m[1], m[2]
            base = f"{base}/{tid}"
            t = customer_tenants()[tid]
            if act == "check":
                t = OB.check(tid)
                AUTH.audit("tenant.check", f"{t['name']} ({tid}): read-only access confirmed", **who)
                return note(True, f"Connected to {t['name']}. The app has the read permissions it needs, and no write permission or Entra admin role that can make changes.", base)
            if act == "exo-setup":
                return XS.begin(tid, me)
            if act == "start":
                if f.get("agree") != "1":
                    raise OB.Problem("Tick the box to confirm the customer has agreed.")
                t = OB.start(tid)
                AUTH.audit("tenant.start", f"{t['name']} ({tid}); customer agreement confirmed by {me['email']}", **who)
                return note(True, f"{t['name']} is connected. The first data shows up within about 15 minutes.", base)
            if act == "option":
                k, on = f.get("name"), f.get("value") == "1"
                if k not in ("exchange", "ai") or t["state"] != "active":
                    raise OB.Problem("That choice is not available.")
                OB.save(tid, **{k: on})
                AUTH.audit("tenant.option", f"{t.get('name')} ({tid}): {k} {'on' if on else 'off'}", **who)
                return note(True, f"{'Exchange reading' if k == 'exchange' else 'AI analysis'} is {'on' if on else 'off'}.", base)
            if act == "disconnect":
                OB.disconnect(tid)
                AUTH.audit("tenant.disconnect", f"{t.get('name')} ({tid})", **who)
                return note(True, "Disconnected. Nothing more is read; the data already here is kept.", base)
            OB.forget(tid)
            AUTH.audit("tenant.forget", f"{t.get('name') or t.get('typed')} ({tid})", **who)
            return note(True, "Removed from the list.", f"{SET}/tenants")
    except (US.Problem, OB.Problem) as ex:
        return note(False, str(ex), base)
    return None


def consent_callback(params, ip):
    """Microsoft sends the admin's browser back here after the approval page. Only check() decides what it means."""
    try:
        tid, err = OB.consent_return(params)
    except OB.Problem as ex:
        return note(False, str(ex), f"{SET}/tenants")
    base = f"{SET}/tenants/{tid}"
    if err:
        return note(False, err, base)
    AUTH.audit("tenant.approved", f"Microsoft reported approval for {tid}", user=LOCAL.sess, ip=ip)
    MT.TOKENS.pop(tid, None)               # the old token does not carry newly approved permissions
    return admin_post(f"{base}/check", {}, ip)


def setup_callback(params, ip):
    """Microsoft sends the admin's browser back here after the one-time Exchange setup sign-in."""
    try:
        tid, err = XS.finish(params, LOCAL.sess, ip)
    except OB.Problem as ex:
        return note(False, str(ex), f"{SET}/tenants")
    base = f"{SET}/tenants" if tid == ST_primary() else f"{SET}/tenants/{tid}"
    return note(False, err, base) if err else base


def pem_to_der(path):
    import base64
    return base64.b64decode("".join(l.strip() for l in open(path) if not l.startswith("-----")))


# ---------- first-run setup: open only while there is no admin ----------
def setup_page(msg="", f=None):
    f = f or {}
    c = AUTH.conf()
    val = lambda k, d="": e(f.get(k) or d)
    m = f'<div class="msg bad">{e(msg)}</div>' if msg else ""
    cert = '<a href="/setup/cert">m365tool-console.cer</a>' if os.path.exists(c["CERT_CRT"]) else "the certificate (<code>users.py setup-code</code> makes it)"
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>Set up · m365tool</title>
<meta name="viewport" content="width=device-width,initial-scale=1">{ICON_LINKS}<style>{CSS}</style></head><body>
{IC.sprite()}<main style="max-width:760px;margin:6vh auto"><h1>Set up m365tool</h1>
<p>You will be the first admin. After this, you add everyone else on the Users page.</p>{m}
<form class="set card" method="post" action="/setup"><label for="code">Setup code <span class="hint">from the server:
<code>users.py setup-code</code>, or the dashboard's service log</span></label>
<input type="text" id="code" name="code" autocomplete="off" placeholder="XXXX-XXXX-XXXX-XXXX" value="{val("code")}">
<label for="tenant">Your Microsoft 365 domain or tenant ID</label><input type="text" id="tenant" name="tenant" placeholder="contoso.com" value="{val("tenant", c.get("TENANT_ID", ""))}">
<label for="cid">Sign-in app: application (client) ID</label><input type="text" id="cid" name="cid" placeholder="00000000-0000-0000-0000-000000000000" value="{val("cid", c.get("CLIENT_ID", ""))}">
<button class="btn" type="submit">Continue with Microsoft</button></form>
<details class="card"><summary><b>Making the sign-in app (once, about 5 minutes)</b></summary><ol>
<li>Entra admin center &gt; App registrations &gt; New registration. Name <code>m365tool console</code>, <b>single tenant</b>.</li>
<li>Redirect URI: platform <b>Web</b>, value <code>{e(AUTH.REDIRECT_URI)}</code>. Register.</li>
<li>Certificates &amp; secrets &gt; Certificates &gt; Upload: {cert}. No client secret.</li>
<li>API permissions &gt; <b>Grant admin consent</b>, so nobody sees a consent page.</li>
<li>Copy the Application (client) ID from Overview into the box above.</li></ol></details></main></body></html>"""


def setup_post(f, ip):
    """Returns (address to go to, None) or (None, message)."""
    try:
        h = AUTH.check_setup_code(f.get("code"), ip)
        tid, _ = OB.resolve(f.get("tenant", ""))
        cid = f.get("cid", "").strip().lower()
        if not GUID_RX.match(cid):
            return None, "The application (client) ID should look like 00000000-0000-0000-0000-000000000000."
        c = {**AUTH.conf(), "TENANT_ID": tid, "CLIENT_ID": cid}
        if not os.path.exists(c["CERT_KEY"]):
            return None, "The sign-in certificate is missing. Run users.py setup-code on the server."
        return AUTH.start("/settings/users", setup={"conf": c, "code_hash": h}), None
    except (AUTH.Refused, OB.Problem) as ex:
        return None, str(ex)


# ---------------------------------------------------------------- routing
import search as SR
SR.bind(sys.modules[__name__])
TID = r"([0-9a-f-]{36})"
ROUTES = [
    (r"/", lambda m, p: p_fleet(p)),
    (r"/health", lambda m, p: p_health(p)),
    (r"/about", lambda m, p: p_about(p)),
    (r"/findings", lambda m, p: p_all_findings(p)),
    (r"/alerts", lambda m, p: p_alerts(p)),
    (r"/reports", lambda m, p: p_fleet_reports(p)),
    (r"/search", lambda m, p: SR.p_search(None, p)),
    (r"/ask/(\d{1,9})", lambda m, p: SR.p_ask(m[1])),
    (rf"/t/{TID}/search", lambda m, p: SR.p_search(m[1], p)),
    (r"/mail-threats", lambda m, p: p_mail_threats(None, p)),
    (r"/settings", lambda m, p: p_settings(p)),
    (r"/settings/users", lambda m, p: p_set_users(p)),
    (r"/settings/users/([0-9]{1,9})/remove", lambda m, p: p_set_user_remove(m[1])),
    (r"/settings/tenants", lambda m, p: p_set_tenants(p)),
    (rf"/settings/tenants/{TID}", lambda m, p: p_set_tenant(m[1], p)),
    (r"/email-check", lambda m, p: p_email_check(p)),
    (r"/email-check/([0-9]{1,9})", lambda m, p: p_ec_one(int(m[1]), p)),
    (r"/email-check/([0-9]{1,9})/ai-sent", lambda m, p: p_ec_sent(int(m[1]))),
    (rf"/t/{TID}/mail-threats", lambda m, p: p_mail_threats(m[1], p)),
    (rf"/t/{TID}/mail-threat/([0-9]{{1,9}})", lambda m, p: p_mail_threat(m[1], m[2], p)),
    (rf"/t/{TID}", lambda m, p: p_tenant(m[1])),
    (rf"/t/{TID}/findings", lambda m, p: p_findings(m[1])),
    (rf"/t/{TID}/finding/([a-z_]{{1,40}})", lambda m, p: p_finding(m[1], m[2])),
    (rf"/t/{TID}/finding/([a-z_]{{1,40}})/ai-(sent|preview)", lambda m, p: p_ai_text(m[1], m[2], m[3])),
    (rf"/t/{TID}/reports", lambda m, p: p_reports(m[1], p)),
    (rf"/t/{TID}/mail-search", lambda m, p: p_mail_search(m[1], p)),
    (rf"/t/{TID}/mail-gateway", lambda m, p: p_gateway(m[1], p)),
    (rf"/t/{TID}/message", lambda m, p: p_message(m[1], p)),
    (rf"/t/{TID}/report/([a-z0-9_]{{1,40}})", lambda m, p: p_report(m[1], m[2], p)),
    (rf"/t/{TID}/users", lambda m, p: p_users(m[1], p)),
    (rf"/t/{TID}/user/([0-9a-f-]{{36}})", lambda m, p: p_user(m[1], m[2])),
    (rf"/t/{TID}/signins", lambda m, p: p_signins(m[1], p)),
    (rf"/t/{TID}/signin/([0-9a-f-]{{36}})", lambda m, p: p_signin(m[1], m[2])),
    (rf"/t/{TID}/activity", lambda m, p: p_activity(m[1], p)),
    (rf"/t/{TID}/events", lambda m, p: p_events(m[1], p)),
    (rf"/t/{TID}/event/([0-9A-Za-z-]{{1,80}})", lambda m, p: p_event(m[1], m[2])),
    (rf"/t/{TID}/roles", lambda m, p: p_roles(m[1])),
    (rf"/t/{TID}/role", lambda m, p: p_role(m[1], p)),
    (rf"/t/{TID}/ca", lambda m, p: p_ca(m[1], p)),
    (rf"/t/{TID}/ca/([0-9a-f-]{{36}})", lambda m, p: p_ca_one(m[1], m[2])),
    (rf"/t/{TID}/licenses", lambda m, p: p_licenses(m[1])),
    (rf"/t/{TID}/license/([0-9a-f-]{{36}})", lambda m, p: p_license(m[1], m[2])),
    (rf"/t/{TID}/score", lambda m, p: p_score(m[1], p)),
    (rf"/t/{TID}/score/([A-Za-z0-9_.-]{{1,120}})", lambda m, p: p_score_one(m[1], m[2])),
]
ROUTES = [(re.compile(r + "$"), f) for r, f in ROUTES]


STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
STATIC_FILES = {"favicon.ico": "image/x-icon", "SteeleGroupLogo.png": "image/png",
                **{f"m365tool-{n}.png": "image/png" for n in (16, 32, 48, 64, 128, 180, 192, 256, 512)}}
MANIFEST = json.dumps({"name": "m365tool", "short_name": "m365tool", "description": V.DESCRIPTION, "start_url": "/",
                       "display": "standalone", "background_color": "#eef2f6", "theme_color": "#14213d",
                       "icons": [{"src": "/static/m365tool.svg", "sizes": "any", "type": "image/svg+xml"},
                                 {"src": "/static/m365tool-192.png", "sizes": "192x192", "type": "image/png"},
                                 {"src": "/static/m365tool-512.png", "sizes": "512x512", "type": "image/png"}]})


class Handler(BaseHTTPRequestHandler):
    server_version = f"m365tool/{V.SHORT}"

    def send(self, code, body, ctype="text/html; charset=utf-8", filename=None, cache=False):
        b = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "max-age=3600" if cache else "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; "
                         "style-src 'unsafe-inline'; img-src 'self' data:; manifest-src 'self'; base-uri 'none'; frame-ancestors 'none'; "
                         "form-action 'self' https://login.microsoftonline.com")
        self.send_header("Referrer-Policy", "same-origin")
        for c in getattr(self, "_cookies", ()):
            self.send_header("Set-Cookie", c)
        self.end_headers()
        self.wfile.write(b)

    def redirect(self, where):
        self.send_response(303)
        self.send_header("Location", where)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        for c in getattr(self, "_cookies", ()):
            self.send_header("Set-Cookie", c)
        self.end_headers()

    def host_ok(self):
        """Only the tunnel's own address: stops other web sites reaching this server through DNS tricks."""
        if (self.headers.get("Host") or "").lower() in ALLOWED:
            return True
        self.send(421, "Wrong host name. Open the dashboard at http://localhost:8443/", "text/plain; charset=utf-8")
        return False

    # ---------- sign-in ----------
    def begin(self):
        """Host check, then the session from the cookie. False when a response was already sent."""
        LOCAL.sess, self._cookies, self._sid, self._stale = None, [], None, False
        if not self.host_ok():
            return False
        sid = tz = None
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == AUTH.COOKIE:
                sid = v
            elif k == "m365tool_tz":
                tz = v
        set_zone(tz)                    # the browser's own time zone; without one, the server's
        if sid:
            LOCAL.sess = AUTH.lookup(sid)
            self._sid, self._stale = (sid, False) if LOCAL.sess else (None, True)
        return True

    def set_cookie(self, sid, max_age):
        self._cookies.append(f"{AUTH.COOKIE}={sid}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={max_age}")

    def auth_get(self, u):
        params = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        ip = self.client_address[0]
        nxt = AUTH.safe_next(params.get("next"))
        if u.path == "/setup/cert":
            crt = AUTH.conf()["CERT_CRT"]
            if AUTH.needs_setup() and os.path.exists(crt):
                return self.send(200, pem_to_der(crt), "application/pkix-cert", filename="m365tool-console.cer")
            return self.redirect("/login")
        if u.path == "/setup":
            return self.send(200, setup_page()) if AUTH.needs_setup() else self.redirect("/login")
        if u.path == "/login":
            if LOCAL.sess:
                return self.redirect(nxt)
            if AUTH.needs_setup():
                return self.redirect("/setup")
            msg, ok = {"out": ("You are signed out.", True),
                       "expired": ("Your session ended (30 minutes without use, or 12 hours in all). Sign in again.", False)
                       }.get(params.get("m"), ("", False))
            return self.send(200, login_page(msg, ok, nxt))
        if u.path == "/auth/start":
            return self.redirect(AUTH.start(nxt) if AUTH.ready() else "/login")
        try:
            if u.path == "/auth/callback":
                user, nxt = AUTH.finish(params, ip)
                via = "microsoft"
            else:
                user, nxt, via = AUTH.use_emergency(params.get("t"), ip), "/", "emergency"
        except AUTH.Refused as ex:
            return self.send(403, login_page(str(ex)))
        except Exception as ex:
            self.log_error("sign-in error: %r", ex)
            return self.send(500, login_page("Sign-in failed on the server. Try again; if it keeps failing, check the dashboard log."))
        if self._sid:
            AUTH.end(self._sid, "replaced by a new sign-in")
        self.set_cookie(AUTH.new_session(user, ip, self.headers.get("User-Agent"), via), AUTH.MAX_AGE)
        return self.redirect(nxt)

    def refuse_signed_out(self, json_reply=False):
        if self._stale:
            self.set_cookie("", 0)
        if json_reply:
            return self.send(401, json.dumps({"error": "You are signed out. Reload the page and sign in."}), "application/json; charset=utf-8")
        return self.send(403, "You are signed out. Reload the page and sign in.", "text/plain; charset=utf-8")

    def not_admin(self):
        return self.send(403, page("Admins only", [("/", "All tenants")], "Settings are for m365tool admins."))

    def same_site(self):
        """The form was sent from one of our own pages."""
        origin = self.headers.get("Origin") or ""
        ref = self.headers.get("Referer") or ""
        return (origin and urllib.parse.urlsplit(origin).netloc.lower() in ALLOWED) or \
            (not origin and ref and urllib.parse.urlsplit(ref).netloc.lower() in ALLOWED)

    def post_setup(self):
        """First-run setup, before anyone can sign in. The one-time code stands in for a session and form token."""
        n = int(self.headers.get("Content-Length") or 0)
        if not AUTH.needs_setup():
            return self.redirect("/login")
        if not self.same_site() or not 0 < n <= 5000:
            return self.send(403, "Refused: use the setup page itself.", "text/plain; charset=utf-8")
        f = {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(n).decode("utf-8", "replace")).items()}
        where, msg = setup_post(f, self.client_address[0])
        return self.redirect(where) if where else self.send(403, setup_page(msg, f))

    def do_POST(self):
        if not self.begin():
            return
        u = urllib.parse.urlsplit(self.path)
        if u.path == "/setup":
            return self.post_setup()
        if not LOCAL.sess:
            return self.refuse_signed_out(u.path in ("/settings/emailcheck/logo", "/email-check/upload"))
        if u.path.startswith("/settings") and LOCAL.sess["role"] != "admin":
            return self.not_admin()
        same = self.same_site()
        n = int(self.headers.get("Content-Length") or 0)
        if u.path == "/settings/emailcheck/logo":
            ok = same and hmac.compare_digest(self.headers.get("X-CSRF") or "", csrf()) and 0 < n <= 1_000_000
            if not ok:
                return self.send(403, json.dumps({"error": "Refused (reload the page, or the file is over 1 MB)."}), "application/json; charset=utf-8")
            try:
                EC.save_logo(self.rfile.read(n))
                return self.send(200, json.dumps({"ok": True}), "application/json; charset=utf-8")
            except ValueError as ex:
                return self.send(400, json.dumps({"error": str(ex)}), "application/json; charset=utf-8")
        if u.path == "/email-check/upload":
            if not same or not (self.headers.get("Content-Type") or "").startswith("application/octet-stream"):
                return self.send(403, json.dumps({"error": "Refused: uploads only from the dashboard's own page."}), "application/json; charset=utf-8")
            try:
                code, j = ec_upload(self, n)
            except Exception as ex:
                self.log_error("error on upload: %r", ex)
                code, j = 500, {"error": f"Upload failed: {ex}"}
            return self.send(code, json.dumps(j), "application/json; charset=utf-8")
        if not same or n > (400000 if u.path == "/settings/emailcheck" else 20000) or not (self.headers.get("Content-Type") or "").startswith("application/x-www-form-urlencoded"):
            return self.send(403, "Refused: settings can only be changed from the dashboard's own pages.", "text/plain; charset=utf-8")
        f = {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(n).decode("utf-8", "replace"), keep_blank_values=True).items()}
        if not hmac.compare_digest(f.get("csrf", ""), csrf()):
            return self.redirect(note(False, "That form was out of date. Nothing was changed; try again."))
        if u.path == "/logout":
            AUTH.end(self._sid)
            AUTH.audit("signout", user=LOCAL.sess, ip=self.client_address[0])
            self.set_cookie("", 0)
            return self.redirect("/login?m=out")
        mt = re.fullmatch(rf"/t/{TID}/mail-threat/([0-9]{{1,9}})/(expect|unexpect)", u.path)
        try:
            where = threat_post(mt[1], mt[2], mt[3], f, self.client_address[0]) if mt else admin_post(u.path, f, self.client_address[0]) if re.match(r"/settings/(users|tenants)/", u.path) else post_route(u.path, f)
        except Exception as ex:
            self.log_error("error on POST %s: %r", u.path, ex)
            where = note(False, f"Something went wrong: {ex}")
        if where is None:
            return self.send(404, "No such action.", "text/plain; charset=utf-8")
        return self.redirect(where)

    def do_GET(self):
        if not self.begin():
            return
        u = urllib.parse.urlsplit(self.path)
        if u.path in ("/login", "/auth/start", "/auth/callback", "/auth/emergency", "/setup", "/setup/cert"):
            return self.auth_get(u)
        if u.path == "/static/nav.js":
            return self.send(200, NAV_JS, "application/javascript; charset=utf-8")
        if u.path == "/static/m365tool.svg":
            return self.send(200, IC.APP_SVG, "image/svg+xml", cache=True)
        if u.path == "/static/m365tool.webmanifest":
            return self.send(200, MANIFEST, "application/manifest+json", cache=True)
        name = "favicon.ico" if u.path == "/favicon.ico" else u.path[8:] if u.path.startswith("/static/") else None
        if name in STATIC_FILES:
            try:
                with open(os.path.join(STATIC_DIR, name), "rb") as fh:
                    return self.send(200, fh.read(), STATIC_FILES[name], cache=True)
            except OSError:
                return self.send(404, "Not found.", "text/plain; charset=utf-8")
        # everything below needs a signed-in person
        if not LOCAL.sess:
            if u.path.startswith("/api/"):
                return self.refuse_signed_out(True)
            if self._stale:
                self.set_cookie("", 0)
            return self.redirect("/login?" + urllib.parse.urlencode({**({"m": "expired"} if self._stale else {}), "next": self.path}))
        if u.path.startswith("/settings") and LOCAL.sess["role"] != "admin":
            return self.not_admin()
        if u.path == "/settings/oauth/callback":
            return self.redirect(oauth_callback({k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}))
        if u.path == "/settings/tenants/callback":
            return self.redirect(consent_callback({k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}, self.client_address[0]))
        if u.path == "/settings/tenants/setup-callback":
            return self.redirect(setup_callback({k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}, self.client_address[0]))
        if u.path == "/settings/tenants/cert":
            if not os.path.exists(OB.CRT):
                return self.send(404, "No certificate yet.", "text/plain; charset=utf-8")
            return self.send(200, pem_to_der(OB.CRT), "application/pkix-cert", filename="m365tool-reader.cer")
        if u.path == "/settings/emailcheck/logo-image":
            lg = EC.logo()
            return self.send(200, lg[0], lg[1]) if lg else self.send(404, "No logo.", "text/plain; charset=utf-8")
        mr = re.fullmatch(r"/email-check/(\d{1,9})/reply\.eml", u.path)
        if mr:
            b = ec_reply_eml(int(mr[1]))
            if not b:
                return self.send(404, "No reply for this check.", "text/plain; charset=utf-8")
            return self.send(200, b, "message/rfc822", filename=f"reply-check-{mr[1]}.eml")
        if u.path == "/api/mail-threats":
            return self.send(200, json.dumps(mail_threat_summary()), "application/json; charset=utf-8")
        params = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        path = u.path.rstrip("/") or "/"
        for rx, fn in ROUTES:
            m = rx.match(path)
            if m:
                try:
                    if path.startswith("/t/") and not q1("SELECT 1 FROM tenants WHERE tenant_id=?", m[1]):
                        return self.send(404, page("Not found", [("/", "All tenants")], "No data for this tenant yet. A newly connected tenant appears after its first collection, within about 15 minutes."))
                    out = fn(m, params)
                except Exception as ex:
                    self.log_error("error on %s: %r", path, ex)
                    return self.send(500, page("Error", [("/", "All tenants")], f"<pre>{e(repr(ex))}</pre>"))
                if out is None:
                    return self.send(404, page("Not found", [("/", "All tenants")], "That item is not in the latest data."))
                if isinstance(out, tuple) and out[0] == "csv":
                    return self.send(200, out[2], "text/csv; charset=utf-8", filename=out[1])
                return self.send(200, out)
        self.send(404, page("Not found", [("/", "All tenants")], "No such page."))

    def log_message(self, fmt, *args):
        line = fmt % args
        # never log one-time sign-in codes or emergency links
        line = re.sub(r"(/settings/oauth/callback|/settings/tenants/callback|/settings/tenants/setup-callback|/auth/callback|/auth/emergency)\?\S*", r"\1?(hidden)", line)
        sys.stdout.write("%s %s\n" % (self.address_string(), line))
        sys.stdout.flush()


if __name__ == "__main__":
    print(f"m365tool dashboard on http://{HOST}:{PORT}", flush=True)
    if AUTH.needs_setup():
        print(f"No admin yet. Setup code (once, 60 minutes): {AUTH.new_setup_code()}  Open http://localhost:{PORT}/setup", flush=True)
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
