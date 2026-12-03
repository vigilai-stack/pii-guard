# Sangeeta Sinha | VigilAI Solutions LLC
"""Small web UI and API.

  GET  /             paste-and-scan page
  GET  /api/status   version, SIE mode, which paths may be scanned
  POST /api/scan     {"text": ..., "filename": ...} or {"path": ...}
  POST /api/guard    {"command": ...}  verdict only; nothing is ever run
  GET  /api/log      last entries of the action log

Settings (environment):
  PII_GUARD_ROOTS  comma-separated folders that /api/scan may read by path.
                   Unset means path scans are off and only pasted text works.
  PII_GUARD_TOKEN  if set, every /api call needs "Authorization: Bearer <token>".
  PII_GUARD_LOG    action log file (default pii-guard-out/action-log.jsonl).

The API never returns full ID values: masked values and hashes only.
Fixes are not offered here; they run from the CLI with a person approving.
"""

import json
import os
import tempfile

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from . import __version__, actions, classify, guard as guard_mod, ignore, policy, scanner, sie

MAX_TEXT = 1_000_000
LAST = {"scan": None, "guards": []}      # in-memory, for the dashboard only
app = FastAPI(title="PII Guard", version=__version__, docs_url="/api/docs", redoc_url=None)


def _roots():
    raw = os.environ.get("PII_GUARD_ROOTS", "")
    return [os.path.realpath(r) for r in raw.split(",") if r.strip()]


def _log_path():
    return os.environ.get("PII_GUARD_LOG", os.path.join("pii-guard-out", "action-log.jsonl"))


def auth(authorization: str = Header(default="")):
    token = os.environ.get("PII_GUARD_TOKEN")
    if token and authorization != "Bearer " + token:
        raise HTTPException(401, "missing or wrong token")


class ScanIn(BaseModel):
    text: str | None = Field(default=None, max_length=MAX_TEXT)
    filename: str = "pasted.txt"
    path: str | None = None
    mode: str = "auto"


class GuardIn(BaseModel):
    command: str = Field(max_length=2000)


def _public(f):
    value = f.get("value", "")
    return {"kind": f["kind"], "masked": f["masked"], "hash": f["hash"], "label": f["label"],
            "confidence": f["confidence"], "why": f["classify_reason"], "check": f["reason"],
            "severity": policy.severity(f["kind"], value), "law": policy.law_line(f["kind"], value),
            "action": policy.ACTION[f["kind"]],
            "locations": [{k: l.get(k) for k in ("file", "line", "commit", "origin")}
                          for l in f["locations"]]}


@app.get("/api/status", dependencies=[Depends(auth)])
def status():
    cfg = sie.config()
    return {"version": __version__, "sie": sie.describe(), "sie_mode": cfg["mode"],
            "models": cfg["models"] if cfg["mode"] != "none" else {},
            "path_scan_roots": _roots()}


@app.post("/api/scan", dependencies=[Depends(auth)])
def scan(body: ScanIn):
    if body.mode not in ("auto", "rules", "sie", "hybrid"):
        raise HTTPException(400, "mode must be auto, rules, sie or hybrid")
    if (body.text is None) == (body.path is None):
        raise HTTPException(400, "send exactly one of text or path")
    if body.text is not None:
        name = os.path.basename(body.filename) or "pasted.txt"
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, name), "w") as handle:
                handle.write(body.text)
            cands = scanner.scan_paths(tmp, [name])
        root = None
    else:
        real = os.path.realpath(body.path)
        roots = _roots()
        if not any(real == r or real.startswith(r + os.sep) for r in roots):
            raise HTTPException(403, "path is outside PII_GUARD_ROOTS" if roots
                                else "path scans are off (set PII_GUARD_ROOTS)")
        if not os.path.exists(real):
            raise HTTPException(404, "no such path")
        root = real if os.path.isdir(real) else os.path.dirname(real)
        cands = (scanner.scan_tree(real) if os.path.isdir(real)
                 else scanner.scan_paths(root, [os.path.basename(real)]))
    try:
        findings, backend, stats = classify.classify_candidates(cands, body.mode)
    except sie.SIEUnavailable as exc:
        raise HTTPException(503, str(exc))
    ignored = []
    if root:
        findings, ignored = ignore.apply(findings, root)
    result = {"backend": backend, "note": stats.get("note"), "candidates": stats["candidates"],
              "cleared_by_checks": stats["cleared_by_checks"], "labels": stats["labels"],
              "ignored": len(ignored), "findings": [_public(f) for f in findings]}
    LAST["scan"] = dict(result, source=(os.path.basename(root) if root else body.filename))
    return result


@app.post("/api/guard", dependencies=[Depends(auth)])
def guard_check(body: GuardIn):
    g = guard_mod.Guard(actions.ActionLog(_log_path()))
    v = g.check_shell(body.command, "web check")
    out = {k: v[k] for k in ("cmd", "verdict", "reasons", "sie_risk") if k in v}
    LAST["guards"] = ([out] + LAST["guards"])[:20]
    return out


@app.get("/api/dashboard", dependencies=[Depends(auth)])
def dashboard():
    scan_ = LAST["scan"]
    by_kind = {}
    if scan_:
        for f in scan_["findings"]:
            row = by_kind.setdefault(f["kind"], {"real_leak": 0, "not_sure": 0, "other": 0})
            row[f["label"] if f["label"] in ("real_leak", "not_sure") else "other"] += 1
    return {"status": status(), "scan": scan_, "by_kind": by_kind, "guards": LAST["guards"],
            "log": log(12)["entries"]}


@app.get("/api/log", dependencies=[Depends(auth)])
def log(limit: int = 50):
    path = _log_path()
    if not os.path.exists(path):
        return {"entries": []}
    with open(path) as handle:
        lines = handle.readlines()[-max(1, min(limit, 500)):]
    return {"entries": [json.loads(l) for l in lines if l.strip()]}


PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>PII Guard</title>
<style>
:root{--bg:#0f1623;--card:#182235;--line:#2a3750;--tx:#e6ecf5;--mut:#8fa0ba;--red:#ff5d6c;--amb:#f5b73d;--grn:#3ccf91;--blu:#5aa2ff}
*{box-sizing:border-box}body{margin:0;font:15px/1.45 system-ui,sans-serif;background:var(--bg);color:var(--tx)}
header{display:flex;align-items:center;gap:14px;padding:16px 28px;border-bottom:1px solid var(--line)}
h1{font-size:22px;margin:0}.sub{color:var(--mut);font-size:13px}
.badge{margin-left:auto;padding:6px 12px;border-radius:99px;font-size:13px;font-weight:600;background:#12385a;color:#9fd0ff}
.badge.none{background:#4a3a12;color:#ffd98a}
main{padding:20px 28px;display:grid;grid-template-columns:repeat(12,1fr);gap:16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px}
.c4{grid-column:span 4}.c6{grid-column:span 6}.c8{grid-column:span 8}.c12{grid-column:span 12}
h2{font-size:13px;letter-spacing:.06em;text-transform:uppercase;color:var(--mut);margin:0 0 10px}
.big{font-size:34px;font-weight:700}.red{color:var(--red)}.amb{color:var(--amb)}.grn{color:var(--grn)}
.bar{display:flex;align-items:center;gap:8px;margin:6px 0;font-size:13px}.bar b{width:70px}
.track{flex:1;height:14px;background:#0f1a2c;border-radius:7px;overflow:hidden;display:flex}
.track i{display:block;height:100%}.i1{background:var(--red)}.i2{background:var(--amb)}.i3{background:#4b5d7d}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{padding:7px 6px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{color:var(--mut);font-weight:600}.pill{padding:2px 8px;border-radius:99px;font-size:12px;font-weight:600}
.real_leak{background:#5a1f27;color:#ffb3bb}.not_sure{background:#5a4311;color:#ffd98a}
.test_data,.example,.placeholder{background:#26344d;color:#b9c8e0}.allowed{background:#12402f;color:#9be8c6}
.blocked{background:#5a1f27;color:#ffb3bb}.needs_approval{background:#5a4311;color:#ffd98a}
code,.mono{font-family:ui-monospace,monospace;font-size:12.5px}
textarea,input{width:100%;background:#0f1a2c;color:var(--tx);border:1px solid var(--line);border-radius:8px;padding:8px;font:13px ui-monospace,monospace}
textarea{height:130px}button{background:var(--blu);color:#06101f;border:0;border-radius:8px;padding:8px 14px;font-weight:700;cursor:pointer;margin:8px 8px 0 0}
.law{color:var(--mut);font-size:12px}.empty{color:var(--mut);padding:8px 0}
</style></head><body>
<header><div><h1>PII Guard</h1><div class="sub">Leaked Aadhaar, PAN, GSTIN, UPI and mobile numbers: found, sorted, fixed with a person approving. Values are always masked.</div></div>
<div id="badge" class="badge">checking SIE...</div></header>
<main>
<section class="card c4"><h2>Findings</h2><div class="big" id="total">0</div>
<div class="sub" id="split">no scan yet</div></section>
<section class="card c8"><h2>By type</h2><div id="kinds" class="empty">Scan some code to see findings by type.</div></section>
<section class="card c12"><h2>Scan pasted code</h2>
<input id="fn" value="Example.java" aria-label="file name"><textarea id="text" aria-label="code to scan" placeholder="Paste code, config or logs"></textarea>
<button onclick="scanText()">Scan</button><span id="sum" class="sub"></span></section>
<section class="card c12"><h2>Findings (masked)</h2><table id="out"><tr><td class="empty">Nothing scanned yet.</td></tr></table></section>
<section class="card c6"><h2>Guard verdicts</h2>
<input id="cmd" value="git push --force origin main" aria-label="command"><button onclick="guardCheck()">Check (never runs it)</button>
<table id="guards" style="margin-top:8px"></table></section>
<section class="card c6"><h2>Recent action log</h2><table id="log"></table></section>
</main>
<script>
const $=id=>document.getElementById(id);
const esc=s=>String(s??"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
async function api(p,b){const r=await fetch(p,b?{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(b)}:{});
 const j=await r.json();if(!r.ok)throw new Error(j.detail||r.status);return j}
function draw(d){
 const st=d.status;$("badge").textContent=st.sie.replace(/^SIE: /,"SIE: ");$("badge").className="badge"+(st.sie_mode==="none"?" none":"");
 const sc=d.scan;
 if(sc){const real=sc.labels.real_leak,ns=sc.labels.not_sure;$("total").innerHTML=sc.findings.length;
  $("split").innerHTML=`<span class="red">${real} real leak</span> · <span class="amb">${ns} not sure</span> · ${sc.findings.length-real-ns} test/example · ${sc.cleared_by_checks} cleared by checks<br>${esc(sc.source)} · classifier: ${esc(sc.backend)}`;
  const kinds=Object.entries(d.by_kind);const mx=Math.max(1,...kinds.map(([,v])=>v.real_leak+v.not_sure+v.other));
  $("kinds").className="";$("kinds").innerHTML=kinds.length?kinds.map(([k,v])=>`<div class="bar"><b>${esc(k)}</b><div class="track">
   <i class="i1" style="width:${v.real_leak/mx*100}%"></i><i class="i2" style="width:${v.not_sure/mx*100}%"></i><i class="i3" style="width:${v.other/mx*100}%"></i></div>${v.real_leak+v.not_sure+v.other}</div>`).join("")
   +'<div class="law">red real leak · amber not sure · grey test data / example / placeholder</div>':'<div class="empty">No findings.</div>';
  $("out").innerHTML="<tr><th>Label</th><th>Type</th><th>Masked</th><th>Where</th><th>Severity</th><th>Why / law</th><th>What to do</th></tr>"+
   sc.findings.map(f=>`<tr><td><span class="pill ${f.label}">${esc(f.label)}</span></td><td>${esc(f.kind)}</td><td class="mono">${esc(f.masked)}</td>
   <td class="mono">${esc(f.locations[0].file)}:${esc(f.locations[0].line)}</td><td>${esc(f.severity)}</td>
   <td>${esc(f.why)}<div class="law">${esc(f.law)}</div></td><td>${esc(f.action)}</td></tr>`).join("")}
 $("guards").innerHTML=d.guards.length?d.guards.map(g=>`<tr><td><span class="pill ${g.verdict}">${esc(g.verdict)}</span></td><td class="mono">${esc(g.cmd)}</td><td>${esc((g.reasons||[]).join(", "))}${g.sie_risk!=null?" · SIE risk "+g.sie_risk:""}</td></tr>`).join(""):'<tr><td class="empty">No checks yet.</td></tr>';
 $("log").innerHTML=d.log.length?d.log.slice().reverse().map(e=>`<tr><td class="mono">${esc((e.time||"").slice(11,19))}</td><td>${esc(e.action)}</td><td><span class="pill ${e.status}">${esc(e.status)}</span></td><td class="mono">${esc(String(e.target||"").slice(0,48))}</td></tr>`).join(""):'<tr><td class="empty">No actions logged yet.</td></tr>'}
async function refresh(){try{draw(await api("/api/dashboard"))}catch(e){$("badge").textContent=e.message}}
async function scanText(){try{const r=await api("/api/scan",{text:$("text").value,filename:$("fn").value});
 $("sum").textContent=" classifier: "+r.backend+(r.note?" ("+r.note+")":"");}catch(e){$("sum").textContent=" error: "+e.message}refresh()}
async function guardCheck(){try{await api("/api/guard",{command:$("cmd").value})}catch(e){}refresh()}
refresh();
</script></body></html>"""


@app.get("/", response_class=HTMLResponse)
def index():
    return PAGE
