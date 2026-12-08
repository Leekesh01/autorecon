# AutoRecon

**Automated reconnaissance for systems you own or are authorized to assess.**

AutoRecon collects publicly available information about a domain, including DNS data, network ownership, HTTP security headers, TLS configuration, and website metadata, and produces a structured JSON or PDF report. It includes a command-line interface and a local web dashboard.

---

## Table of Contents

1. [Legal and Ethical Use](#legal-and-ethical-use)
2. [Features](#features)
3. [Requirements](#requirements)
4. [Installation](#installation)
5. [Usage](#usage)
6. [Command-Line Options](#command-line-options)
7. [Local Dashboard](#local-dashboard)
8. [Reports](#reports)
9. [Understanding the Report](#understanding-the-report)
10. [Safeguards](#safeguards)
11. [Project Structure](#project-structure)
12. [Limitations](#limitations)
13. [Troubleshooting](#troubleshooting)
14. [Contributing](#contributing)

---

## Legal and Ethical Use

Use AutoRecon **only** on systems you own or have **explicit written permission** to test. Unauthorized scanning may be illegal in your jurisdiction.

- The port check is disabled by default and runs only when you pass `--authorized` (CLI) or tick the authorization box (dashboard).
- All other modules make a small number of ordinary requests, such as DNS lookups and standard web page loads.
- The authors accept no liability for misuse of this tool.

---

## Features

| Module | What it does |
|---|---|
| **DNS enumeration** | A, AAAA, NS, MX, TXT, SOA, CNAME and CAA records; SPF and DMARC checks; subdomain discovery from a wordlist |
| **IP information** | IP resolution, reverse DNS, public/private classification, network owner and range via RDAP |
| **Port check** *(opt-in)* | Throttled TCP connect check with banner grabbing, limited to 100 ports per run |
| **HTTP header analysis** | Security header audit and score, technology disclosure, cookie flag review, HTTP-to-HTTPS redirect check |
| **SSL/TLS analysis** | Certificate details, expiry, negotiated cipher, and supported protocol versions (TLS 1.0 to 1.3) |
| **Web discovery** | Page title, technology fingerprinting, internal and external links, `robots.txt`, `sitemap.xml`, `security.txt` |
| **Reporting** | JSON and PDF reports with findings sorted by severity (High, Medium, Low, Info) |
| **Local dashboard** | Browser interface served on `127.0.0.1` only |

---

## Requirements

- Python 3.8 or newer
- Internet access for the target being assessed
- Python packages (listed in `requirements.txt`):
  - `dnspython` for full DNS enumeration (optional; without it only basic A/AAAA lookups run)
  - `reportlab` for PDF reports (optional; without it only JSON reports are produced)

---

## Installation

```bash
git clone https://github.com/Leekesh01/autorecon.git
cd autorecon
python -m pip install -r requirements.txt
```

No Git? Click **Code → Download ZIP** on the GitHub page, extract it, and open a terminal in that folder.

---

## Usage

**Basic scan (no port check):**

```bash
python autorecon.py example.com --pdf
```

**Scan with port check (authorized targets only):**

```bash
python autorecon.py example.com --authorized --ports 22,80,443 --pdf
```

**Skip modules and name the output:**

```bash
python autorecon.py example.com --skip ports,web --out example_report --pdf
```

**Custom subdomain wordlist:**

```bash
python autorecon.py example.com --subdomains wordlist.txt --pdf
```

Use `python3` instead of `python` on macOS and Linux if needed.

---

## Command-Line Options

| Option | Description | Default |
|---|---|---|
| `target` | Domain or hostname to assess | required |
| `--authorized` | Confirms you have permission; **required** for the port check | off |
| `--ports` | Comma-separated ports or ranges (e.g. `22,80,8000-8100`) | 18 common ports |
| `--subdomains` | Path to a subdomain wordlist (first 5000 entries used) | built-in list |
| `--skip` | Modules to skip: `dns,ip,ports,headers,tls,web` | none |
| `--out` | Output file prefix | `report` |
| `--pdf` | Also generate a PDF report | off |

---

## Local Dashboard

```bash
python autorecon_ui.py
```

Your browser opens `http://127.0.0.1:8765`. Enter a target, choose modules, and run the scan. Results appear as cards, with JSON and PDF downloads. Copies are saved in a `reports/` folder.

To use a different port:

```bash
# Windows PowerShell
$env:PORT=9000; python autorecon_ui.py

# macOS / Linux
PORT=9000 python autorecon_ui.py
```

Press `Ctrl+C` to stop the server. The subdomain wordlist option is available in the command-line tool only.

---

## Reports

**JSON** contains the full raw data from every module, plus a severity-sorted `summary` list. It is suitable for scripts and further analysis.

**PDF** is a readable report with a summary of findings followed by one section per module.

**Severity levels**

| Level | Meaning |
|---|---|
| High | Needs prompt attention (e.g. expired certificate) |
| Medium | Should be fixed in the next planned update |
| Low | Minor hardening improvement |
| Info | Observation only |

---

## Understanding the Report

A plain-language guide to every term in an AutoRecon report. Values differ for every target, so use the "How to read it" notes to interpret your own results.

### Severity levels

| Level | Meaning |
|---|---|
| **High** | Real risk, fix soon (e.g. expired certificate) |
| **Medium** | Worth fixing in the next planned update |
| **Low** | Small, optional improvement |
| **Info** | An observation, not a problem |

### 1. DNS enumeration

DNS is the internet's phonebook. It turns a name like `example.com` into addresses and tells the world where to send web traffic and email. "Enumeration" means listing what it publicly says.

| Term | Plain meaning |
|---|---|
| **A record** | The site's IPv4 address (older style, e.g. `104.21.78.90`) |
| **AAAA record** | The same address in the newer, longer IPv6 style |
| **NS (name servers)** | The servers that manage the domain's DNS records |
| **MX (mail exchange)** | Where the domain's email is delivered. Lower numbers have higher priority |
| **TXT** | Free-text notes, often used for ownership proof and email rules |
| **SOA** | Admin details about the DNS zone: primary server, contact, version, refresh timers |
| **CNAME** | An alias that points one name to another |
| **CAA** | Lists which certificate authorities may issue certificates for the domain |
| **SPF** | A list of who is allowed to send email for the domain |
| **DMARC** | The rule for what to do with fake emails pretending to be from the domain |
| **Subdomain** | A sub-site such as `blog.example.com` or `mail.example.com` |

**How to read it**
- SPF and DMARC present: good. Spoofed email is harder to send.
- SPF or DMARC `MISSING`: anyone could send email that appears to come from the domain.
- DMARC policy: `none` only monitors, `quarantine` sends suspicious mail to spam, `reject` blocks it (strongest).
- Many subdomains: each is another entry point, so confirm all are known and still needed.

### 2. IP information

| Term | Plain meaning |
|---|---|
| **IP address** | The numeric address of a server on the internet |
| **Reverse DNS** | The name that belongs to an IP. A dash means none is set, which is common |
| **Public** | Reachable from the internet (not a private office or home address) |
| **Network / Owner** | The organization that owns the address block, from RDAP registry data |
| **Range** | The full block of addresses that organization owns |
| **Country** | Where the block is registered. Blank means the registry did not say |

**How to read it**
- Owner is a CDN (Cloudflare, Akamai): the site sits behind a protective middleman, and the real server is hidden.
- Owner is a cloud or hosting provider (AWS, Google, DigitalOcean): the site is hosted there.
- Owner is the company itself: it runs its own servers and is responsible for protecting them directly.

### 3. Port check (authorized targets only)

A port is a numbered "door" on a server. Each service uses a different door, and only the doors the business needs should be open.

| Port | Service | Expected? |
|---|---|---|
| 80 | Website (unencrypted) | Yes, usually redirects to 443 |
| 443 | Website (secure) | Yes |
| 22 | Remote administration (SSH) | Only if needed, ideally restricted |
| 21 | File transfer (FTP) | Usually not wanted |
| 25 / 465 / 587 | Sending email | Only on mail servers |
| 3306 / 5432 / 6379 | Databases (MySQL, PostgreSQL, Redis) | Should almost never be open to the internet |
| 3389 | Windows Remote Desktop | Risky if open to the internet |

**How to read it:** only 80 and 443 open is good. An open database or remote desktop port is high priority. A skipped check means authorization was not asserted.

### 4. HTTP headers

Headers are hidden notes a website sends to the browser with every page. Some are security instructions.

| Term | Plain meaning | Impact if missing |
|---|---|---|
| **HTTP / HTTPS** | Unencrypted vs. encrypted web delivery | n/a |
| **Status 200** | "OK, page delivered." Others: 301/302 redirect, 403 forbidden, 404 not found, 500 server error | n/a |
| **Header score** | Share of the 7 checked security headers that are present | Lower score, weaker hardening |
| **strict-transport-security (HSTS)** | Tells browsers to always use HTTPS | Visitors can be pushed to the insecure version |
| **content-security-policy (CSP)** | Lists where the page may load content from | Makes injection attacks easier |
| **x-frame-options** | Stops other sites from embedding the page invisibly | Allows clickjacking |
| **x-content-type-options** | Stops browsers from guessing file types | Minor hardening |
| **referrer-policy** | Controls what is shared about where visitors came from | Minor privacy leak |
| **permissions-policy** | Switches off unneeded browser features (camera, location) | Minor hardening |
| **cross-origin-opener-policy** | Isolates the page from other sites' pop-ups | Minor, optional |
| **Disclosure** (`server`, `x-powered-by`) | The site announces its software | Gives attackers a hint, low risk |
| **Cookie flags** (`Secure`, `HttpOnly`, `SameSite`) | Safety settings on small files stored in the browser | Cookies are easier to steal or misuse |

**How to read it:** 80 or higher is good, 50 to 79 is average, below 50 needs work. HSTS and CSP matter most. Missing minor headers are nice to have.

### 5. SSL/TLS

TLS (formerly SSL) is the encryption behind the browser padlock. The certificate is the site's digital ID card.

| Term | Plain meaning | Good looks like |
|---|---|---|
| **Certificate** | Digital ID proving the site is genuine | Valid, not expired |
| **Subject (commonName)** | The domain the certificate was issued to | Matches the site |
| **Issuer** | The trusted organization that issued it | A known authority (Let's Encrypt, DigiCert, Google Trust Services) |
| **Valid until / Days remaining** | Expiry date | More than 30 days left |
| **SAN** | The list of domain names the certificate covers | Includes the main domain and `www` |
| **Protocol (TLS 1.0 to 1.3)** | The encryption version. 1.3 is newest; 1.0 and 1.1 are outdated | 1.2 and 1.3 on, 1.0 and 1.1 off |
| **Cipher** | The specific scrambling method in use | AES-256 or similar |
| **Bits** | Key size. More bits means harder to break | 128 or 256 |
| **Validation failed** | Certificate is expired, mismatched or untrusted | Never. Visitors see a browser warning |

**How to read it:** TLS 1.2/1.3 only with a valid certificate is strong. Under 30 days left means renew soon. Expired or failed is high priority. TLS 1.0/1.1 enabled means outdated versions are still accepted.

### 6. Web discovery

| Term | Plain meaning | Notes |
|---|---|---|
| **Title** | The page name shown in the browser tab | n/a |
| **Technologies** | Software recognized from the page (WordPress, Shopify, Cloudflare, React) | Shows what the site is built with |
| **Generator** | The site-builder software, if announced | Outdated CMS versions are a risk |
| **Internal links** | Links to other pages on the same site | Indicates site size |
| **External domains** | Other sites this page links to or loads from | Each is a dependency to review |
| **robots.txt** | A public note telling search engines which paths to skip | Paths like `/admin/` reveal that they exist; not a flaw by itself |
| **sitemap.xml** | A page list for search engines | Normal and good |
| **security.txt** | Contact note for researchers reporting issues | Recommended; add one if missing |
| **humans.txt** | A credits note | Unimportant |

### Quick analogy guide

| Section | Analogy |
|---|---|
| DNS | A phonebook and postal address |
| IP information | The shop's street address and building owner |
| Port check | Trying which doors of a building are unlocked |
| HTTP headers | Rules posted at the entrance for every visitor |
| TLS | A sealed envelope plus an ID card |
| Web discovery | The shop window and a "staff only" sign |

---

## Safeguards

- Port checking is opt-in and rate-limited, capped at 100 ports per run, and records the authorization assertion and timestamp in the report.
- The dashboard binds to `127.0.0.1` only, uses a per-session token, and validates the Host header.
- Target input is validated before any scan starts.
- The tool performs TCP connect checks only and includes no exploitation features.

---

## Project Structure

```
autorecon/
├── autorecon.py        # Core scanning modules and command-line tool
├── autorecon_ui.py     # Local web dashboard
├── requirements.txt    # Python dependencies
└── README.md
```

---

## Limitations

- AutoRecon is a **reconnaissance tool, not a vulnerability scanner**. A clean report does not mean a system is secure.
- Subdomain discovery depends on the wordlist and finds only names that resolve.
- TLS 1.0 and 1.1 detection depends on your local OpenSSL build and may report "unknown" on some systems.
- Sites behind CDNs or firewalls (such as Cloudflare) show the CDN's addresses, not the origin server.
- Results reflect what is visible at scan time and can differ between scans.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `pip` is not recognized | Use `python -m pip install -r requirements.txt` |
| `can't open file 'autorecon.py'` | Run the command from the folder that contains the file |
| No PDF produced | Install reportlab: `python -m pip install reportlab` |
| DNS shows only basic results | Install dnspython: `python -m pip install dnspython` |
| Dashboard does not open | Check the terminal for errors, keep the terminal open, and try another port with `PORT` |

---

## Contributing

Issues and pull requests are welcome. Please keep contributions consistent with the project's authorized-use principles. Do not add exploitation or evasion features.

---

## Authors

<a href="https://github.com/Leekesh01">Leekesh Suryavanshi</a> & 
<a href="https://github.com/Leekesh01">Rudransh Sharma</a>

---

*For authorized security assessment and educational use only.*
