#!/usr/bin/env python3
"""
AutoRecon - lightweight automated reconnaissance for targets YOU OWN or are
explicitly AUTHORIZED to assess.
"""
import argparse, concurrent.futures as cf, datetime as dt, ipaddress, json, re
import socket, ssl, sys, time, urllib.request, urllib.error, urllib.parse
from html.parser import HTMLParser

try:
    import dns.resolver, dns.reversename, dns.zone, dns.query  # dnspython
    HAVE_DNS = True
except ImportError:
    HAVE_DNS = False

UA = "AutoRecon/1.0 (authorized security assessment)"
TIMEOUT = 8
DEFAULT_PORTS = [21, 22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995,
                 3306, 3389, 5432, 6379, 8080, 8443]
MAX_PORTS = 100
BUILTIN_SUBS = ["www", "mail", "ftp", "api", "dev", "staging", "test", "admin",
                "portal", "vpn", "blog", "shop", "cdn", "static", "m", "ns1", "ns2"]

def now(): return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")

def normalize_target(t):
    t = t.strip()
    if "://" in t: t = urllib.parse.urlparse(t).hostname or t
    return t.lower().rstrip(".")

# ---------------------------------------------------------------- 1. DNS
def dns_enum(domain, wordlist=None):
    out = {"records": {}, "subdomains": [], "email_security": {}, "notes": []}
    if not HAVE_DNS:
        out["notes"].append("dnspython not installed; using basic A/AAAA lookups only (pip install dnspython)")
        try:
            out["records"]["A/AAAA"] = sorted({r[4][0] for r in socket.getaddrinfo(domain, None)})
        except socket.gaierror as e:
            out["notes"].append(f"resolution failed: {e}")
        return out
    res = dns.resolver.Resolver(); res.lifetime = TIMEOUT
    for rt in ["A", "AAAA", "NS", "MX", "TXT", "SOA", "CNAME", "CAA"]:
        try:
            out["records"][rt] = [r.to_text() for r in res.resolve(domain, rt)]
        except Exception:
            pass
    txt = " ".join(out["records"].get("TXT", []))
    spf = re.findall(r'v=spf1[^"]*', txt)
    out["email_security"]["SPF"] = spf[0] if spf else "MISSING"
    try:
        d = [r.to_text() for r in res.resolve("_dmarc." + domain, "TXT")]
        out["email_security"]["DMARC"] = d[0] if d else "MISSING"
    except Exception:
        out["email_security"]["DMARC"] = "MISSING"
    words = BUILTIN_SUBS
    if wordlist:
        with open(wordlist) as f:
            words = [w.strip() for w in f if w.strip()][:5000]
    def probe(w):
        fq = f"{w}.{domain}"
        try:
            return fq, [r.to_text() for r in res.resolve(fq, "A")]
        except Exception:
            return None
    with cf.ThreadPoolExecutor(10) as ex:
        for r in ex.map(probe, words):
            if r: out["subdomains"].append({"name": r[0], "a": r[1]})
    return out

# ---------------------------------------------------------------- 2. IP info
def http_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        return json.loads(r.read().decode())

def ip_info(target):
    out = {"addresses": []}
    try:
        ips = sorted({r[4][0] for r in socket.getaddrinfo(target, None)})
    except socket.gaierror as e:
        return {"error": f"cannot resolve: {e}", "addresses": []}
    for ip in ips:
        a = ipaddress.ip_address(ip)
        e = {"ip": ip, "version": a.version, "is_global": a.is_global, "is_private": a.is_private}
        try: e["reverse_dns"] = socket.gethostbyaddr(ip)[0]
        except Exception: e["reverse_dns"] = None
        if a.is_global:
            try:
                j = http_json(f"https://rdap.org/ip/{ip}")
                e["rdap"] = {"name": j.get("name"), "handle": j.get("handle"),
                             "range": f'{j.get("startAddress")} - {j.get("endAddress")}',
                             "country": j.get("country"), "type": j.get("type")}
            except Exception as ex:
                e["rdap_error"] = str(ex)
        out["addresses"].append(e)
    return out

# ---------------------------------------------------------------- 3. Ports
def parse_ports(s):
    ports = set()
    for part in s.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-"); ports.update(range(int(a), int(b) + 1))
        elif part: ports.add(int(part))
    return sorted(p for p in ports if 0 < p < 65536)

def port_check(target, ports, authorized, delay=0.05):
    if not authorized:
        return {"skipped": True, "reason": "Port checking requires --authorized (you must own the target or have written permission)."}
    if len(ports) > MAX_PORTS:
        return {"skipped": True, "reason": f"Refusing more than {MAX_PORTS} ports per run."}
    try: ip = socket.gethostbyname(target)
    except socket.gaierror as e: return {"skipped": True, "reason": str(e)}
    res = {"authorization_asserted": True, "asserted_at": now(), "ip": ip, "open": [], "checked": len(ports)}
    for p in ports:
        s = socket.socket(); s.settimeout(2)
        try:
            if s.connect_ex((ip, p)) == 0:
                banner = ""
                try:
                    s.settimeout(1); banner = s.recv(128).decode(errors="replace").strip()
                except Exception: pass
                res["open"].append({"port": p, "banner": banner[:100] or None})
        finally: s.close()
        time.sleep(delay)
    return res

# ---------------------------------------------------------------- 4. HTTP headers
SEC_HEADERS = {
    "strict-transport-security": "Forces HTTPS (HSTS)",
    "content-security-policy": "Mitigates XSS / injection",
    "x-frame-options": "Clickjacking protection",
    "x-content-type-options": "Stops MIME sniffing",
    "referrer-policy": "Controls referrer leakage",
    "permissions-policy": "Restricts browser features",
    "cross-origin-opener-policy": "Cross-origin isolation",
}
def fetch(url, method="GET", maxbytes=300_000):
    req = urllib.request.Request(url, method=method, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            body = r.read(maxbytes) if method == "GET" else b""
            return r.status, dict(r.headers), body, r.geturl()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), (e.read(maxbytes) if method == "GET" else b""), url
    except Exception as e:
        return None, {"_error": str(e)}, b"", url

def header_analysis(target):
    out = {}
    for scheme in ("https", "http"):
        st, h, _, final = fetch(f"{scheme}://{target}/", "GET")
        if st is None:
            out[scheme] = {"error": h.get("_error")}; continue
        hl = {k.lower(): v for k, v in h.items()}
        present = {k: hl[k] for k in SEC_HEADERS if k in hl}
        missing = [{"header": k, "purpose": v} for k, v in SEC_HEADERS.items() if k not in hl]
        leaks = {k: hl[k] for k in ("server", "x-powered-by", "x-aspnet-version", "x-generator") if k in hl}
        cookies = [v for k, v in h.items() if k.lower() == "set-cookie"]
        cookie_issues = []
        for c in cookies:
            cl = c.lower(); name = c.split("=")[0]
            if "secure" not in cl: cookie_issues.append(f"{name}: missing Secure")
            if "httponly" not in cl: cookie_issues.append(f"{name}: missing HttpOnly")
            if "samesite" not in cl: cookie_issues.append(f"{name}: missing SameSite")
        score = round(100 * len(present) / len(SEC_HEADERS))
        out[scheme] = {"status": st, "final_url": final, "all_headers": h,
                       "security_headers_present": present, "security_headers_missing": missing,
                       "information_leaks": leaks, "cookie_issues": cookie_issues,
                       "header_score": score}
    if "status" in out.get("http", {}):
        out["http_redirects_to_https"] = out["http"]["final_url"].startswith("https://")
    return out

# ---------------------------------------------------------------- 5. TLS
def tls_analysis(host, port=443):
    out = {}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as s:
            with ctx.wrap_socket(s, server_hostname=host) as t:
                cert = t.getpeercert()
                out["negotiated"] = {"protocol": t.version(), "cipher": t.cipher()[0], "bits": t.cipher()[2]}
                out["chain_valid"] = True
    except ssl.SSLCertVerificationError as e:
        out["chain_valid"] = False; out["verify_error"] = e.verify_message
        try:
            c2 = ssl.create_default_context(); c2.check_hostname = False; c2.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=TIMEOUT) as s:
                with c2.wrap_socket(s, server_hostname=host) as t:
                    der = t.getpeercert(binary_form=True)
                    cert = {"_note": "unverified cert, DER length %d" % len(der)}
        except Exception as e2:
            return {"error": str(e2), **out}
    except Exception as e:
        return {"error": f"TLS connection failed: {e}"}
    if "notAfter" in cert:
        exp = dt.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
        out["certificate"] = {
            "subject": dict(x[0] for x in cert.get("subject", [])),
            "issuer": dict(x[0] for x in cert.get("issuer", [])),
            "not_before": cert.get("notBefore"), "not_after": cert["notAfter"],
            "days_remaining": (exp - dt.datetime.now(dt.timezone.utc)).days,
            "san": [v for k, v in cert.get("subjectAltName", [])],
            "serial": cert.get("serialNumber"), "version": cert.get("version")}
    protos = {"TLSv1.0": ssl.TLSVersion.TLSv1, "TLSv1.1": ssl.TLSVersion.TLSv1_1,
              "TLSv1.2": ssl.TLSVersion.TLSv1_2, "TLSv1.3": ssl.TLSVersion.TLSv1_3}
    support = {}
    for name, v in protos.items():
        try:
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
            c.minimum_version = c.maximum_version = v
            try: c.set_ciphers("ALL:@SECLEVEL=0")
            except ssl.SSLError: pass
            with socket.create_connection((host, port), timeout=TIMEOUT) as s:
                with c.wrap_socket(s, server_hostname=host): support[name] = True
        except ssl.SSLError: support[name] = False
        except Exception: support[name] = None
    out["protocol_support"] = support
    findings = []
    if support.get("TLSv1.0"): findings.append("TLS 1.0 enabled (deprecated)")
    if support.get("TLSv1.1"): findings.append("TLS 1.1 enabled (deprecated)")
    if not support.get("TLSv1.3"): findings.append("TLS 1.3 not supported")
    d = out.get("certificate", {}).get("days_remaining")
    if d is not None and d < 0: findings.append("Certificate EXPIRED")
    elif d is not None and d < 30: findings.append(f"Certificate expires in {d} days")
    if out.get("chain_valid") is False: findings.append(f"Certificate validation failed: {out.get('verify_error')}")
    out["findings"] = findings
    return out

# ---------------------------------------------------------------- 6. Web discovery
class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(); self.title = ""; self._t = False; self.meta = {}; self.links = set(); self.scripts = set()
    def handle_starttag(self, tag, a):
        a = dict(a)
        if tag == "title": self._t = True
        elif tag == "meta" and a.get("name"): self.meta[a["name"].lower()] = a.get("content", "")
        elif tag == "a" and a.get("href"): self.links.add(a["href"])
        elif tag == "script" and a.get("src"): self.scripts.add(a["src"])
    def handle_endtag(self, tag):
        if tag == "title": self._t = False
    def handle_data(self, d):
        if self._t: self.title += d.strip()

TECH_SIGS = {"WordPress": r"wp-content|wp-includes", "Drupal": r"Drupal|/sites/default/",
             "Joomla": r"/media/jui/|Joomla", "Shopify": r"cdn\.shopify\.com",
             "React": r"react(\.|-dom)|data-reactroot", "Vue": r"vue(\.min)?\.js|data-v-",
             "jQuery": r"jquery[-.\d]*(\.min)?\.js", "Bootstrap": r"bootstrap(\.min)?\.(css|js)",
             "Cloudflare": r"cloudflare", "Angular": r"ng-version|angular"}

def web_discovery(target):
    out = {}
    base = f"https://{target}"
    st, h, body, final = fetch(base + "/")
    if st is None:
        base = f"http://{target}"; st, h, body, final = fetch(base + "/")
    if st is None: return {"error": h.get("_error")}
    html = body.decode(errors="replace")
    p = PageParser()
    try: p.feed(html)
    except Exception: pass
    host = urllib.parse.urlparse(final).hostname
    internal, external = set(), set()
    for l in p.links:
        u = urllib.parse.urljoin(final, l); hn = urllib.parse.urlparse(u).hostname
        if u.startswith("http"): (internal if hn and hn.endswith(host) else external).add(u.split("#")[0])
    blob = html + " ".join(f"{k}:{v}" for k, v in h.items())
    out.update({"url": final, "status": st, "title": p.title, "meta_generator": p.meta.get("generator"),
                "meta_description": p.meta.get("description"),
                "technologies": sorted(k for k, rx in TECH_SIGS.items() if re.search(rx, blob, re.I)),
                "internal_links": sorted(internal)[:40], "external_domains": sorted({urllib.parse.urlparse(u).hostname for u in external})[:40],
                "scripts": sorted(p.scripts)[:30], "common_files": {}})
    for path in ["/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/humans.txt"]:
        s, hh, b, _ = fetch(base + path)
        if s == 200 and b and b"<html" not in b[:300].lower():
            entry = {"found": True, "size": len(b)}
            txt = b.decode(errors="replace")
            if path == "/robots.txt":
                entry["disallowed"] = re.findall(r"(?im)^disallow:\s*(\S+)", txt)[:40]
                entry["sitemaps"] = re.findall(r"(?im)^sitemap:\s*(\S+)", txt)
            elif path == "/sitemap.xml":
                entry["urls"] = re.findall(r"<loc>([^<]+)</loc>", txt)[:40]
            else: entry["preview"] = txt[:300]
            out["common_files"][path] = entry
        else:
            out["common_files"][path] = {"found": False}
    return out

# ---------------------------------------------------------------- 7. Reports
def write_json(report, path):
    with open(path, "w") as f: json.dump(report, f, indent=2, default=str)

def write_pdf(report, path):
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib import colors
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from xml.sax.saxutils import escape as esc
    ss = getSampleStyleSheet()
    small = ParagraphStyle("s", parent=ss["Normal"], fontSize=8, leading=10)
    story = []
    def H(t): story.extend([Spacer(1, 10), Paragraph(esc(t), ss["Heading2"])])
    def P(t): story.append(Paragraph(esc(str(t)), ss["Normal"]))
    def T(rows, widths=None):
        if not rows: return
        rows = [[Paragraph(esc(str(c)), small) for c in r] for r in rows]
        t = Table(rows, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8eef7")),
                               ("GRID", (0, 0), (-1, -1), 0.25, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        story.extend([t, Spacer(1, 6)])
    story.append(Paragraph("AutoRecon Report", ss["Title"]))
    P(f"Target: {report['target']}"); P(f"Generated (UTC): {report['generated']}")
    H("Summary of Findings")
    f = report.get("summary", [])
    if f: T([["Severity", "Finding"]] + [[s, m] for s, m in f], [70, 450])
    else: P("No notable findings.")
    d = report["modules"].get("dns")
    if d:
        H("1. DNS Enumeration")
        T([["Type", "Value"]] + [[k, "\n".join(v)] for k, v in d["records"].items()], [60, 460])
        T([["Email control", "Value"]] + [[k, v] for k, v in d["email_security"].items()], [100, 420])
        if d["subdomains"]: T([["Subdomain", "A"]] + [[s["name"], ", ".join(s["a"])] for s in d["subdomains"]], [260, 260])
    ip = report["modules"].get("ip")
    if ip and ip.get("addresses"):
        H("2. IP Information")
        T([["IP", "Reverse DNS", "Network", "Country"]] + [[a["ip"], a.get("reverse_dns") or "-", (a.get("rdap") or {}).get("name", "-"), (a.get("rdap") or {}).get("country", "-")] for a in ip["addresses"]], [120, 170, 160, 70])
    pc = report["modules"].get("ports")
    if pc:
        H("3. Port Check")
        if pc.get("skipped"): P(pc["reason"])
        else:
            P(f"Authorization asserted at {pc['asserted_at']}; {pc['checked']} ports checked on {pc['ip']}.")
            T([["Port", "Banner"]] + [[o["port"], o["banner"] or "-"] for o in pc["open"]] if pc["open"] else [["Result"], ["No open ports among those checked"]], [80, 440])
    hd = report["modules"].get("headers")
    if hd:
        H("4. HTTP Header Analysis")
        for scheme in ("https", "http"):
            s = hd.get(scheme, {})
            if "error" in s: P(f"{scheme.upper()}: {s['error']}"); continue
            P(f"{scheme.upper()} status {s['status']} | header score {s['header_score']}/100")
            if s["security_headers_missing"]: T([["Missing header", "Purpose"]] + [[m["header"], m["purpose"]] for m in s["security_headers_missing"]], [200, 320])
            if s["information_leaks"]: T([["Leaking header", "Value"]] + [[k, v] for k, v in s["information_leaks"].items()], [200, 320])
            for c in s["cookie_issues"]: P("Cookie: " + c)
    tl = report["modules"].get("tls")
    if tl:
        H("5. SSL/TLS Analysis")
        if "error" in tl: P(tl["error"])
        else:
            c = tl.get("certificate", {})
            T([["Field", "Value"], ["Subject", c.get("subject")], ["Issuer", c.get("issuer")], ["Valid until", c.get("not_after")],
               ["Days remaining", c.get("days_remaining")], ["SAN", ", ".join(c.get("san", []))],
               ["Negotiated", tl.get("negotiated")], ["Protocols", tl.get("protocol_support")]], [100, 420])
            for x in tl["findings"]: P("- " + x)
    wd = report["modules"].get("web")
    if wd and "error" not in wd:
        H("6. Web Information Discovery")
        T([["Field", "Value"], ["Title", wd["title"]], ["Technologies", ", ".join(wd["technologies"]) or "-"],
           ["Generator", wd.get("meta_generator") or "-"], ["External domains", ", ".join(wd["external_domains"][:15]) or "-"]], [100, 420])
        T([["File", "Found"]] + [[k, v["found"]] for k, v in wd["common_files"].items()], [200, 320])
    SimpleDocTemplate(path, pagesize=letter, leftMargin=36, rightMargin=36, topMargin=36, bottomMargin=36).build(story)

# ---------------------------------------------------------------- Orchestration
def summarize(m):
    f = []
    d = m.get("dns", {})
    es = d.get("email_security", {})
    if es.get("SPF") == "MISSING": f.append(("Medium", "No SPF record"))
    if es.get("DMARC") == "MISSING": f.append(("Medium", "No DMARC record"))
    for scheme, s in m.get("headers", {}).items():
        if isinstance(s, dict) and "security_headers_missing" in s and scheme == "https":
            for x in s["security_headers_missing"]:
                f.append(("Low" if x["header"] not in ("strict-transport-security", "content-security-policy") else "Medium", f"Missing header: {x['header']}"))
            for k, v in s["information_leaks"].items(): f.append(("Info", f"Header discloses technology: {k}: {v}"))
            for c in s["cookie_issues"]: f.append(("Low", "Cookie flag: " + c))
    if m.get("headers", {}).get("http_redirects_to_https") is False: f.append(("Medium", "HTTP does not redirect to HTTPS"))
    for x in m.get("tls", {}).get("findings", []): f.append(("High" if "EXPIRED" in x or "validation" in x else "Medium", x))
    for o in m.get("ports", {}).get("open", []): f.append(("Info", f"Open port {o['port']}"))
    order = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
    return sorted(f, key=lambda x: order[x[0]])

def main():
    ap = argparse.ArgumentParser(description="AutoRecon - authorized reconnaissance")
    ap.add_argument("target", help="domain or hostname (e.g. example.com)")
    ap.add_argument("--authorized", action="store_true",
                    help="assert you own the target or have written permission; REQUIRED for port checking")
    ap.add_argument("--ports", default=",".join(map(str, DEFAULT_PORTS)))
    ap.add_argument("--subdomains", metavar="WORDLIST", help="custom subdomain wordlist")
    ap.add_argument("--skip", default="", help="comma list of modules to skip: dns,ip,ports,headers,tls,web")
    ap.add_argument("--out", default="report", help="output file prefix")
    ap.add_argument("--pdf", action="store_true", help="also write PDF report")
    a = ap.parse_args()
    target = normalize_target(a.target)
    skip = set(a.skip.split(","))
    m = {}
    steps = [("dns", lambda: dns_enum(target, a.subdomains)), ("ip", lambda: ip_info(target)),
             ("ports", lambda: port_check(target, parse_ports(a.ports), a.authorized)),
             ("headers", lambda: header_analysis(target)), ("tls", lambda: tls_analysis(target)),
             ("web", lambda: web_discovery(target))]
    for name, fn in steps:
        if name in skip: continue
        print(f"[*] {name} ...", file=sys.stderr)
        try: m[name] = fn()
        except Exception as e: m[name] = {"error": f"{type(e).__name__}: {e}"}
    report = {"tool": "AutoRecon 1.0", "target": target, "generated": now(),
              "authorized_flag": a.authorized, "modules": m, "summary": summarize(m)}
    write_json(report, a.out + ".json"); print(f"[+] {a.out}.json", file=sys.stderr)
    if a.pdf:
        try: write_pdf(report, a.out + ".pdf"); print(f"[+] {a.out}.pdf", file=sys.stderr)
        except ImportError: print("[!] pip install reportlab for PDF output", file=sys.stderr)
    for sev, msg in report["summary"][:15]: print(f"  [{sev}] {msg}")

if __name__ == "__main__":
    main()