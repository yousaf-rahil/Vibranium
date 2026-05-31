<div align="center">

```
██╗   ██╗██╗██████╗ ██████╗  █████╗ ███╗   ██╗██╗██╗   ██╗███╗   ███╗
██║   ██║██║██╔══██╗██╔══██╗██╔══██╗████╗  ██║██║██║   ██║████╗ ████║
██║   ██║██║██████╔╝██████╔╝███████║██╔██╗ ██║██║██║   ██║██╔████╔██║
╚██╗ ██╔╝██║██╔══██╗██╔══██╗██╔══██║██║╚██╗██║██║██║   ██║██║╚██╔╝██║
 ╚████╔╝ ██║██████╔╝██║  ██║██║  ██║██║ ╚████║██║╚██████╔╝██║ ╚═╝ ██║
  ╚═══╝  ╚═╝╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝ ╚═════╝ ╚═╝     ╚═╝
```

### URL Threat Intelligence Scanner

*Named after the strongest material in the Marvel universe — built to shield you from malicious URLs*

---

![Python](https://img.shields.io/badge/Python-3.8+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Security](https://img.shields.io/badge/Topic-Cybersecurity-red?style=for-the-badge&logo=shield&logoColor=white)
![Threading](https://img.shields.io/badge/Feature-Multi--Threaded-blue?style=for-the-badge&logo=processwire&logoColor=white)
![VirusTotal](https://img.shields.io/badge/API-VirusTotal-394EFF?style=for-the-badge&logo=virustotal&logoColor=white)
![License](https://img.shields.io/badge/Use-Educational%20Only-yellow?style=for-the-badge&logo=bookstack&logoColor=white)
![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=for-the-badge)

</div>

---

## What is Vibranium?

**Vibranium** is a Python-based URL threat intelligence scanner built as a cybersecurity portfolio project. It analyses any URL across **5 detection layers simultaneously** using multi-threading, assigns a **risk score from 0 to 100**, and produces a colour-coded terminal report or a professional PDF — all from a clean CLI interface.

> **Designed for:** Security students, SOC analysts, and anyone who wants to verify a suspicious link before clicking it.

---

## Features

- **Multi-threaded scanning** — all 5 checks run in parallel via `threading`, reducing scan time significantly
- **Pattern analysis** — regex-based detection of IPs, suspicious keywords, URL shorteners, homograph attacks
- **Domain age verification** — WHOIS lookup to flag newly registered domains (a common phishing signal)
- **SSL/TLS validation** — verifies certificate validity, detects self-signed and expired certs
- **VirusTotal integration** — queries 70+ antivirus engines via the free VT API
- **Redirect chain analysis** — follows and maps every redirect hop, flags destination changes
- **Risk scoring engine** — weighted 0–100 score with four verdict tiers
- **Coloured terminal output** — green / yellow / red results using `colorama`
- **Bulk URL scanning** — scan an entire `.txt` file with a live `tqdm` progress bar
- **PDF report generation** — professional branded report saved to `reports/` via `fpdf2`
- **Scan history logging** — every scan appended to `logs/scan_history.log`
- **Whitelist support** — trusted domains skip straight to informational-only scan
- **Full CLI interface** — `argparse`-powered with `--url`, `--bulk`, `--report`, `--history`, `--api`

---

## Detection Methods

| Check | Library | What It Detects | Max Score |
|---|---|---|---|
| **Pattern Analysis** | `re`, `validators` | IP addresses in URL, `@` symbol, URL shorteners, excessive hyphens, suspicious keywords (`login`, `verify`, `paypal`...), Unicode homograph attacks, excessive subdomains, abnormal URL length | +95 |
| **Domain Age** | `python-whois` | Newly registered domains (<30 days), recently registered domains (<180 days), unverifiable WHOIS records | +30 |
| **SSL Certificate** | `ssl`, `socket` | Missing HTTPS, expired certificates, self-signed certificates, invalid/untrusted certificate authority | +45 |
| **VirusTotal** | `requests` | Flagged by 1–5 engines (suspicious), 6–15 engines (malicious), 15+ engines (high confidence malicious) | +70 |
| **Redirect Chain** | `requests` | 2–3 redirect hops, 4+ excessive hops, final destination domain differs from original, infinite redirect loops | +35 |

---

## Risk Scoring

| Score Range | Rating | Colour | Recommended Action |
|---|---|---|---|
| **0 – 19** | ✅ SAFE | 🟢 Green | URL appears safe to visit |
| **20 – 39** | ⚠️ LOW RISK | 🟡 Yellow | Exercise caution — verify before visiting |
| **40 – 69** | 🔶 MEDIUM RISK | 🟠 Orange | Avoid this URL — multiple suspicious signals |
| **70 – 100** | 🚨 HIGH RISK | 🔴 Red | DO NOT visit — strong malicious indicators |

---

## Requirements

**Python 3.8+** required.

```bash
pip install -r requirements.txt
```

| Package | Purpose |
|---|---|
| `requests` | HTTP calls for VT API and redirect chain |
| `python-whois` | WHOIS domain age lookup |
| `colorama` | Coloured terminal output |
| `validators` | URL format validation |
| `fpdf2` | PDF report generation |
| `tqdm` | Progress bar for bulk scans |
| `tabulate` | Summary table formatting |
| `python-dotenv` | Loads API key from `.env` file |

---

## Installation

```bash
# 1. Clone the repository
git clone https://github.com/yousaf-rahil/vibranium.git
cd vibranium

# 2. Install dependencies
pip install -r requirements.txt

# 3. (Optional) Add your VirusTotal API key
#    Get a free key at: https://www.virustotal.com
echo "VIRUSTOTAL_API_KEY=your_key_here" > .env

# 4. Run
python3 main.py --url https://example.com
```

> **VirusTotal API key is optional.** All other checks run without it. The free tier allows 500 lookups/day and 4 requests/minute.

---

## Usage

### Single URL Scan
```bash
python3 main.py --url https://suspicious-site.com
```

### Single URL with VirusTotal
```bash
python3 main.py --url https://suspicious-site.com --api YOUR_VT_KEY
```

### Single URL with PDF Report
```bash
python3 main.py --url https://suspicious-site.com --report
```

### Bulk Scan from File
```bash
python3 main.py --bulk data/sample_urls.txt
```

### Bulk Scan with Reports
```bash
python3 main.py --bulk data/sample_urls.txt --report
```

### View Scan History
```bash
python3 main.py --history
```

### Full Help
```bash
python3 main.py --help
```

### Sample `urls.txt` format
```
# Lines starting with # are ignored
https://google.com
https://suspicious-domain.net/login
http://192.168.1.1/admin
```

---

## Sample Output

```
  ██╗   ██╗██╗██████╗ ██████╗  █████╗ ███╗   ██╗██╗██╗   ██╗███╗   ███╗
  ...

  [✔] VirusTotal API key loaded
  ==================================================
  [→] Target : https://suspicious-login.example.com
  ==================================================
  [i] Launching Vibranium scan engine...

  Scanning: 100%|██████████████████████████████| 5/5 [00:21]

  ==================================================
    ANALYSIS RESULTS
  ==================================================
    URL Analyzed : https://suspicious-login.example.com
    Risk Score   : 75
    Risk Rating  : HIGH RISK — Likely Malicious
  ==================================================
    FINDINGS

    [Patterns]  +45 pts
      • IP address used instead of domain name
      • Suspicious keyword found: login

    [SSL]  +20 pts
      • No HTTPS — connection is not secure

    [Domain Age]  +30 pts
      • Very new domain — only 3 days old

    [VirusTotal]  +0 pts
      • VirusTotal: 0/92 engines flagged — appears clean
  ==================================================
    ✘  DO NOT visit — strong malicious indicators
  ==================================================
```

---

## Project Structure

```
Vibranium/
│
├── main.py                   # Entry point — CLI, argparse, scan orchestration
├── detector.py               # URLDetector class — threading engine, score aggregation
│
├── checks/
│   ├── __init__.py
│   ├── pattern_check.py      # Regex patterns, keywords, IP, shorteners, redirects
│   ├── domain_check.py       # WHOIS domain age lookup
│   ├── ssl_check.py          # SSL/TLS certificate validation
│   └── virustotal_check.py   # VirusTotal API v3 integration
│
├── utils/
│   ├── __init__.py
│   ├── colors.py             # Colorama terminal colours, ASCII banner
│   ├── logger.py             # Scan history logging to logs/
│   └── reporter.py           # fpdf2 PDF report generation
│
├── data/
│   ├── whitelist.txt         # Trusted domains — always scanned, never blocked
│   ├── shorteners.txt        # Known URL shortener domains
│   ├── sample_urls.txt       # Demo URLs for testing
│   └── test_urls.txt         # Full test dataset (safe, suspicious, IP, HTTP)
│
├── tests.py                  # 43-test component test suite with mocked network calls
├── requirements.txt
├── .env.example              # Template for API key setup
└── .gitignore
```

---

## Code Preview

The core of Vibranium — `URLDetector` runs all 5 checks simultaneously using Python threading:

```python
class URLDetector:

    def __init__(self, url, api_key=None):
        self.url          = url
        self.api_key      = api_key
        self.total_score  = 0
        self.all_findings = []
        self.results      = {}
        self._lock        = threading.Lock()   # prevents race conditions

    def run_all_checks(self):
        checks = [
            ("Patterns",   check_patterns,   self.url),
            ("Redirects",  check_redirects,  self.url),
            ("Domain Age", check_domain_age, self.url),
            ("SSL",        check_ssl,        self.url),
            ("VirusTotal", check_virustotal, self.url, self.api_key),
        ]

        threads = []
        for name, func, *args in checks:
            t = threading.Thread(
                target=self._run_check,
                args=(name, func, *args)
            )
            t.daemon = True
            threads.append(t)

        for t in threads: t.start()   # launch all 5 simultaneously
        for t in threads: t.join()    # wait for all to complete

    def _run_check(self, name, func, *args):
        result = func(*args)
        with self._lock:               # thread-safe write
            self.results[name] = result
```

---

## Running Tests

Vibranium ships with a 43-test component suite. All network calls are mocked — no real HTTP requests are made (except one live SSL test against google.com):

```bash
# Run all 43 tests
python3 tests.py

# Run a specific module
python3 tests.py --test patterns
python3 tests.py --test ssl
python3 tests.py --test redirects
python3 tests.py --test domain
python3 tests.py --test detector
python3 tests.py --test validation
```

Expected output:
```
  Passed : 43/43
  Failed : 0/43
  [✔] All tests passed — Vibranium components are healthy!
```

---

## Technical Highlights

- **Multi-threading** — 5 checks run in parallel; a `threading.Lock()` prevents race conditions during score aggregation
- **Monkey-patching** for tqdm progress tracking — `_run_check` is wrapped at runtime to call `progress.update(1)` after each thread completes
- **Modular architecture** — each check is a standalone function returning `{"score": int, "findings": [str]}`, making them independently testable and extensible
- **Graceful degradation** — every check wraps network calls in `try/except`; a failed check never crashes the scan, it returns a safe fallback result
- **Latin-1 sanitisation** — all text passed to `fpdf2` is sanitised through a `_sanitize()` helper that converts Unicode em-dashes, smart quotes, and other characters that Helvetica cannot render

---

## Limitations

- WHOIS lookups can time out on some registrars — domain age check is skipped gracefully when this happens
- VirusTotal free tier is rate-limited to 4 requests/minute and 500/day — bulk scans add a delay between requests
- SSL check uses `ssl.create_default_context()` which enforces strict certificate validation — some legitimate sites with misconfigured certs may score higher than expected
- Redirect chain check makes a live HTTP request — some URLs may block automated requests

---

## Disclaimer

> **Vibranium is built strictly for educational purposes and authorised security testing.**
>
> - Do **not** use this tool against systems or URLs you do not have explicit permission to test
> - Scanning a URL submits it to VirusTotal's public database — **do not scan private or sensitive URLs**
> - The author accepts no responsibility for misuse of this tool
> - All test URLs in this project are either public domains or dummy/non-existent examples

---

## Author

<div align="center">

**Yousaf Rahil**
*Cybersecurity Student | Python Developer*

[![LinkedIn](https://img.shields.io/badge/LinkedIn-Yousaf%20Rahil-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white)](https://linkedin.com/in/yousaf-rahil-589a812a8)
[![GitHub](https://img.shields.io/badge/GitHub-yousaf--rahil-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/yousaf-rahil)

*Certifications: Google Cybersecurity Professional | Solera IT Security*

</div>

---

<div align="center">

*Built with Python 🐍 | Inspired by Marvel's Vibranium 🛡️ | For the cybersecurity community*

</div>
