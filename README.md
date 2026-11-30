# 🛡️ Link Inspector — Phishing, Malware & OSINT URL Analyzer

A lightweight, passive cybersecurity & OSINT command-line tool built in Python to inspect suspicious URLs, detect domain spoofing/scam indicators, analyze static HTML/JS code without executing payloads, crawl internal domain paths, and integrate with the `urlscan.io` sandbox.

## ✨ Key Features

- **WHOIS & Domain Age Intelligence:** Automatically flags newly registered domains (< 30 days) and high-risk registrars commonly associated with disposable phishing or scam campaigns.
- **Redirect Chain Tracer:** Follows and logs full HTTP/HTTPS redirect hops (`301`, `302`, `404`, etc.) without rendering malicious client-side scripts.
- **Static HTML/JS Code Inspection:**
  - Detects obfuscated JavaScript patterns (`eval()`, `atob()`, `String.fromCharCode`, hex-encoded strings, `document.write()`).
  - Identifies hidden `<iframe>` elements (`display:none`, `0x0` dimensions).
  - Flags insecure form submissions over unencrypted `HTTP`.
- **Technology Fingerprinting & Context Engine:** Identifies analytics, CDNs, and JS libraries (e.g., Baidu Analytics, Cloudflare, SweetAlert2, Shopify, Meta/TikTok Pixels) with actionable security context.
- **Internal Domain Crawler:** Crawls `robots.txt`, `sitemap.xml`, and internal links (up to 25 pages) to uncover hidden campaign landing pages.
- **urlscan.io Integration:** Supports querying public archive results without an API key, fetching unlisted scan UUIDs directly, or submitting live sandbox scans when `URLSCAN_API_KEY` is configured.

## 🚀 Installation

```bash
git clone https://github.com/cybercopdotpro/link-inspector.git
cd link-inspector

python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
playwright install chromium      # Linux/Ubuntu: playwright install-deps chromium