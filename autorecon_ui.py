#!/usr/bin/env python3
"""AutoRecon local dashboard. Run:  python autorecon_ui.py   then open http://127.0.0.1:8765
Binds to 127.0.0.1 only. Needs autorecon.py in the same folder. Stdlib only."""
import json, os, re, secrets, sys, threading, time, uuid, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import autorecon as ar

HOST, PORT = "127.0.0.1", int(os.environ.get("PORT", 8765))
TOKEN = secrets.token_urlsafe(24)
OUTDIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")
os.makedirs(OUTDIR, exist_ok=True)
JOBS = {}
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$|^\d{1,3}(\.\d{1,3}){3}$")
MODULES = ["dns", "ip", "ports", "headers", "tls", "web"]

def run_job(jid, target, mods, authorized, ports, wl_sub):
    job = JOBS[jid]; m = {}
    steps = {"dns": lambda: ar.dns_enum(target), "ip": lambda: ar.ip_info(target),
             "ports": lambda: ar.port_check(target, ports, authorized),
             "headers": lambda: ar.header_analysis(target), "tls": lambda: ar.tls_analysis(target),
             "web": lambda: ar.web_discovery(target)}
    for name in MODULES:
        if name not in mods: continue
        job["current"] = name
        try: m[name] = steps[name]()
        except Exception as e: m[name] = {"error": f"{type(e).__name__}: {e}"}
        job["done"].append(name)
    report = {"tool": "AutoRecon 1.0", "target": target, "generated": ar.now(),
              "authorized_flag": authorized, "modules": m, "summary": ar.summarize(m)}
    base = os.path.join(OUTDIR, f"{target}_{jid[:8]}")
    ar.write_json(report, base + ".json")
    try: ar.write_pdf(report, base + ".pdf"); job["pdf"] = True
    except Exception as e: job["pdf"] = False; job["pdf_error"] = str(e)
    job["base"] = base; job["report"] = report; job["status"] = "done"

PAGE = r"""<!doctype html><html><head><meta charset="utf-8"><title>AutoRecon</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--bg:#f6f7f9;--card:#fff;--tx:#1b1f24;--mu:#667085;--bd:#dde1e7;--ac:#2563eb;--hi:#dc2626;--me:#d97706;--lo:#2563eb;--in:#667085}
@media(prefers-color-scheme:dark){:root{--bg:#0f1115;--card:#181b21;--tx:#e7e9ee;--mu:#98a2b3;--bd:#2a2f38;--ac:#60a5fa}}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 system-ui,Segoe UI,sans-serif;background:var(--bg);color:var(--tx)}
header{padding:16px 24px;border-bottom:1px solid var(--bd);background:var(--card);display:flex;justify-content:space-between;align-items:center}
h1{font-size:18px;margin:0}main{max-width:1000px;margin:0 auto;padding:20px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:16px;margin-bottom:16px}
label{display:block;font-weight:600;margin:10px 0 4px}input[type=text]{width:100%;padding:9px;border:1px solid var(--bd);border-radius:6px;background:var(--bg);color:var(--tx)}
.mods label{display:inline-block;font-weight:400;margin:4px 14px 4px 0}
.auth{border:1px solid var(--me);border-radius:8px;padding:10px;margin-top:12px}.auth label{font-weight:400;margin:0}
button{background:var(--ac);color:#fff;border:0;padding:9px 18px;border-radius:6px;font-weight:600;cursor:pointer;margin-top:14px}
button:disabled{opacity:.5;cursor:default}a.dl{color:var(--ac);margin-right:14px;font-weight:600}
table{width:100%;border-collapse:collapse;margin:6px 0 12px}td,th{border-bottom:1px solid var(--bd);padding:6px 8px;text-align:left;vertical-align:top;word-break:break-word}th{color:var(--mu);font-weight:600;width:28%}
.badge{padding:1px 8px;border-radius:10px;color:#fff;font-size:12px;font-weight:600}
.High{background:var(--hi)}.Medium{background:var(--me)}.Low{background:var(--lo)}.Info{background:var(--in)}
.mu{color:var(--mu)}h2{font-size:15px;margin:0 0 8px}.bar{height:6px;background:var(--bd);border-radius:3px;overflow:hidden;margin-top:10px}.bar>div{height:100%;background:var(--ac);width:0;transition:width .3s}
</style></head><body>
<header><h1>AutoRecon <span class="mu">local dashboard</span></h1><span class="mu">127.0.0.1 only</span></header>
<main>
<div class="card"><label for="t">Target (domain or IP)</label><input id="t" type="text" placeholder="example.com" autocomplete="off">
<label>Modules</label><div class="mods" id="mods"></div>
<label for="p">Ports (used only when port check is on)</label><input id="p" type="text" value="22,80,443,8080,8443">
<div class="auth"><label><input type="checkbox" id="a"> I own this target or have written permission to test it. Required to enable the port check.</label></div>
<button id="go">Run scan</button><div class="bar" id="bar" hidden><div></div></div><div id="st" class="mu" style="margin-top:8px"></div></div>
<div id="out"></div></main>
<script>
const TOKEN="__TOKEN__",MODS=[["dns","DNS enumeration"],["ip","IP information"],["ports","Port check (authorized)"],["headers","HTTP headers"],["tls","SSL/TLS"],["web","Web discovery"]];
const $=id=>document.getElementById(id);
$("mods").innerHTML=MODS.map(m=>`<label><input type="checkbox" value="${m[0]}" ${m[0]=="ports"?"":"checked"}> ${m[1]}</label>`).join("");
function el(tag,attrs,...kids){const e=document.createElement(tag);for(const k in attrs||{})e[k]=attrs[k];kids.flat().forEach(c=>e.append(c instanceof Node?c:String(c??"-")));return e}
function kv(rows){const t=el("table");rows.forEach(r=>t.append(el("tr",{},el("th",{},r[0]),el("td",{},typeof r[1]=="object"&&r[1]!==null?JSON.stringify(r[1]):r[1]))));return t}
function card(title,...c){return el("div",{className:"card"},el("h2",{},title),...c)}
function render(j){const r=j.report,m=r.modules,o=$("out");o.innerHTML="";
 const dl=el("div",{className:"card"},el("a",{className:"dl",href:`/download/${j.id}.json?token=${TOKEN}`},"Download JSON"));
 if(j.pdf)dl.append(el("a",{className:"dl",href:`/download/${j.id}.pdf?token=${TOKEN}`},"Download PDF"));else dl.append(el("span",{className:"mu"},"PDF unavailable (pip install reportlab)"));
 dl.append(el("div",{className:"mu"},`Target ${r.target} · ${r.generated}`));o.append(dl);
 const sm=el("table");(r.summary.length?r.summary:[["Info","No notable findings"]]).forEach(s=>sm.append(el("tr",{},el("td",{style:"width:90px"},el("span",{className:"badge "+s[0]},s[0])),el("td",{},s[1]))));o.append(card("Summary of findings",sm));
 if(m.dns){const d=m.dns,c=card("1. DNS enumeration");c.append(kv(Object.entries(d.records).map(([k,v])=>[k,v.join(" | ")])));c.append(kv(Object.entries(d.email_security)));
  if(d.subdomains.length)c.append(kv(d.subdomains.map(s=>[s.name,s.a.join(", ")])));(d.notes||[]).forEach(n=>c.append(el("div",{className:"mu"},n)));o.append(c)}
 if(m.ip){const c=card("2. IP information");if(m.ip.error)c.append(m.ip.error);(m.ip.addresses||[]).forEach(a=>c.append(kv([["IP",a.ip],["Reverse DNS",a.reverse_dns],["Public",a.is_global],["Network",(a.rdap||{}).name],["Range",(a.rdap||{}).range],["Country",(a.rdap||{}).country]])));o.append(c)}
 if(m.ports){const p=m.ports,c=card("3. Port check");if(p.skipped)c.append(p.reason);else{c.append(el("div",{className:"mu"},`${p.checked} ports checked on ${p.ip}`));c.append(p.open.length?kv(p.open.map(x=>[x.port,x.banner])):"No open ports among those checked.")}o.append(c)}
 if(m.headers){const c=card("4. HTTP headers");["https","http"].forEach(s=>{const h=m.headers[s]||{};if(h.error){c.append(kv([[s.toUpperCase(),h.error]]));return}
  c.append(kv([[s.toUpperCase()+" status",h.status],["Header score",h.header_score+"/100"],["Missing",h.security_headers_missing.map(x=>x.header).join(", ")||"none"],["Disclosure",h.information_leaks],["Cookie issues",h.cookie_issues.join("; ")||"none"]]))});o.append(c)}
 if(m.tls){const t=m.tls,c=card("5. SSL/TLS");if(t.error)c.append(t.error);else{const ce=t.certificate||{};c.append(kv([["Subject",ce.subject],["Issuer",ce.issuer],["Valid until",ce.not_after],["Days remaining",ce.days_remaining],["SAN",(ce.san||[]).join(", ")],["Negotiated",t.negotiated],["Protocols",t.protocol_support],["Findings",t.findings.join("; ")||"none"]]))}o.append(c)}
 if(m.web){const w=m.web,c=card("6. Web discovery");if(w.error)c.append(w.error);else{c.append(kv([["URL",w.url],["Title",w.title],["Technologies",w.technologies.join(", ")],["Generator",w.meta_generator],["External domains",w.external_domains.join(", ")],["Internal links",w.internal_links.length],["robots.txt disallowed",((w.common_files["/robots.txt"]||{}).disallowed||[]).join(", ")]]));
  c.append(kv(Object.entries(w.common_files).map(([k,v])=>[k,v.found?"found":"not found"])))}o.append(c)}}
$("go").onclick=async()=>{const mods=[...document.querySelectorAll("#mods input:checked")].map(i=>i.value);
 const body={target:$("t").value.trim(),modules:mods,authorized:$("a").checked,ports:$("p").value};
 $("go").disabled=true;$("out").innerHTML="";$("bar").hidden=false;$("bar").firstChild.style.width="5%";$("st").textContent="Starting...";
 const r=await fetch("/api/scan",{method:"POST",headers:{"Content-Type":"application/json","X-Token":TOKEN},body:JSON.stringify(body)});const j=await r.json();
 if(!r.ok){$("st").textContent="Error: "+j.error;$("go").disabled=false;$("bar").hidden=true;return}
 const iv=setInterval(async()=>{const s=await (await fetch("/api/job/"+j.id+"?token="+TOKEN)).json();
  $("bar").firstChild.style.width=Math.max(5,100*s.done.length/s.total)+"%";$("st").textContent=s.status=="done"?"Complete":"Running: "+(s.current||"...");
  if(s.status=="done"){clearInterval(iv);$("go").disabled=false;$("bar").hidden=true;render(s)}},1000)};
</script></body></html>"""

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _ok_host(self):
        return self.headers.get("Host", "") in (f"127.0.0.1:{PORT}", f"localhost:{PORT}")
    def _send(self, code, body, ctype="application/json", extra=None):
        b = body if isinstance(body, bytes) else body.encode()
        self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(b)))
        self.send_header("X-Content-Type-Options", "nosniff"); self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(b)
    def _tok(self, q): return secrets.compare_digest(self.headers.get("X-Token", q.get("token", "")), TOKEN)
    def do_GET(self):
        if not self._ok_host(): return self._send(403, '{"error":"bad host"}')
        from urllib.parse import urlparse, parse_qs
        u = urlparse(self.path); q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/": return self._send(200, PAGE.replace("__TOKEN__", TOKEN), "text/html; charset=utf-8")
        if not self._tok(q): return self._send(403, '{"error":"bad token"}')
        mt = re.match(r"^/api/job/([0-9a-f-]{36})$", u.path)
        if mt:
            j = JOBS.get(mt.group(1))
            if not j: return self._send(404, '{"error":"no such job"}')
            return self._send(200, json.dumps({k: v for k, v in j.items() if k != "base"}, default=str))
        md = re.match(r"^/download/([0-9a-f-]{36})\.(json|pdf)$", u.path)
        if md:
            j = JOBS.get(md.group(1)); ext = md.group(2)
            if not j or j.get("status") != "done": return self._send(404, '{"error":"not ready"}')
            path = j["base"] + "." + ext
            if not os.path.exists(path): return self._send(404, '{"error":"missing"}')
            ct = "application/pdf" if ext == "pdf" else "application/json"
            return self._send(200, open(path, "rb").read(), ct, {"Content-Disposition": f'attachment; filename="{os.path.basename(path)}"'})
        self._send(404, '{"error":"not found"}')
    def do_POST(self):
        if not self._ok_host() or self.path != "/api/scan": return self._send(403, '{"error":"forbidden"}')
        if not self._tok({}): return self._send(403, '{"error":"bad token"}')
        try:
            d = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 10000)))
            target = ar.normalize_target(str(d.get("target", "")))
            if not HOST_RE.match(target): return self._send(400, '{"error":"Enter a valid domain or IPv4 address."}')
            mods = [x for x in d.get("modules", []) if x in MODULES]
            if not mods: return self._send(400, '{"error":"Select at least one module."}')
            authorized = bool(d.get("authorized"))
            if "ports" in mods and not authorized:
                return self._send(400, '{"error":"Tick the authorization box to run the port check, or untick the port check."}')
            ports = ar.parse_ports(str(d.get("ports", ""))) or ar.DEFAULT_PORTS
            if len(ports) > ar.MAX_PORTS: return self._send(400, json.dumps({"error": f"Max {ar.MAX_PORTS} ports."}))
        except Exception:
            return self._send(400, '{"error":"bad request"}')
        jid = str(uuid.uuid4())
        JOBS[jid] = {"id": jid, "status": "running", "current": None, "done": [], "total": len(mods)}
        threading.Thread(target=run_job, args=(jid, target, mods, authorized, ports, None), daemon=True).start()
        self._send(200, json.dumps({"id": jid}))

if __name__ == "__main__":
    srv = ThreadingHTTPServer((HOST, PORT), H)
    url = f"http://127.0.0.1:{PORT}"
    print(f"AutoRecon dashboard running at {url}  (Ctrl+C to stop)")
    if not os.environ.get("NO_BROWSER"): threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try: srv.serve_forever()
    except KeyboardInterrupt: print("\nStopped.")
