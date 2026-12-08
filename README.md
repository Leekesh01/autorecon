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
9. [Safeguards](#safeguards)
10. [Project Structure](#project-structure)
11. [Limitations](#limitations)
12. [Troubleshooting](#troubleshooting)
13. [Contributing](#contributing)
14. [License](#license)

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
git clone https://github.com/[YOUR-USERNAME]/autorecon.git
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

## License

[Choose a license, e.g. MIT. Add a `LICENSE` file and name it here.]

---

*For authorized security assessment and educational use only.*
