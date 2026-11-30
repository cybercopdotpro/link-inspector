import os
import re
import sys
import time
import json
import argparse
import whois
import requests
from collections import deque
from datetime import datetime, timezone
from urllib.parse import urlparse, urljoin
from bs4 import BeautifulSoup

from dynamic_scanner import DynamicSandboxScanner

USER_AGENT = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"

TECH_KNOWLEDGE_BASE = {
    "Baidu Analytics": {
        "patterns": [r"hm\.baidu\.com/hm?\.js"],
        "risk": "KONTEKSTS (Nav ļaunatūra)",
        "explanation": "Ķīnas meklētājprogrammas Baidu analītikas rīks. Norāda uz Ķīnas izcelsmes izstrādātāju vai mārketinga tīklu — ja vietne mērķē uz Rietumu pircējiem, tas ir spēcīgs krāpnieciska veikala indikators."
    },
    "Google Analytics": {
        "patterns": [r"googletagmanager\.com/gtag/js", r"google-analytics\.com/analytics\.js"],
        "risk": "DROŠS",
        "explanation": "Standarta Google apmeklētāju statistikas un konversiju uzskaites rīks."
    },
    "Google Tag Manager": {
        "patterns": [r"googletagmanager\.com/gtm\.js"],
        "risk": "DROŠS",
        "explanation": "Google skriptu pārvaldības konteiners (ļauj ielādēt citus mārketinga un analītikas skriptus)."
    },
    "jsDelivr": {
        "patterns": [r"cdn\.jsdelivr\.net"],
        "risk": "DROŠS",
        "explanation": "Publisks satura piegādes tīkls (CDN) atvērtā pirmkoda JavaScript bibliotēku ielādei."
    },
    "Cloudflare": {
        "patterns": [r"challenges\.cloudflare\.com", r"cloudflareinsights\.com"],
        "risk": "KONTEKSTS",
        "explanation": "Cloudflare CDN un aizsardzības starpniekserveris. Slēpj patieso servera IP adresi."
    },
    "SweetAlert2": {
        "patterns": [r"sweetalert2"],
        "risk": "KONTEKSTS (Nav ļaunatūra)",
        "explanation": "JavaScript bibliotēka uznirstošo logu (pop-up) veidošanai. Viltus veikalos bieži izmanto viltotiem laimestiem vai maksājuma kļūdu imitācijai."
    },
    "Shopify": {
        "patterns": [r"cdn\.shopify\.com", r"Shopify\.theme"],
        "risk": "DROŠS",
        "explanation": "E-komercijas platforma interneta veikaliem."
    },
    "WordPress": {
        "patterns": [r"/wp-content/", r"/wp-includes/"],
        "risk": "DROŠS",
        "explanation": "WordPress satura vadības sistēma."
    },
    "TikTok Pixel": {
        "patterns": [r"analytics\.tiktok\.com"],
        "risk": "KONTEKSTS",
        "explanation": "TikTok reklāmu izsekošanas kods — bieži sastopams agresīvās dropshipping un viltus veikalu kampaņās."
    },
    "Meta Pixel": {
        "patterns": [r"connect\.facebook\.net/.*/fbevents\.js"],
        "risk": "KONTEKSTS",
        "explanation": "Facebook/Instagram reklāmu izsekošanas skripts."
    }
}


class LinkAnalyzer:
    def __init__(
        self,
        url: str,
        urlscan_api_key: str = None,
        urlscan_result_url: str = None,
        max_crawl_pages: int = 25,
        enable_playwright: bool = True
    ):
        cleaned = self._clean_input_url(url)
        self.raw_url = cleaned if cleaned.startswith(("http://", "https://")) else f"https://{cleaned}"
        self.urlscan_api_key = urlscan_api_key or os.getenv("URLSCAN_API_KEY")
        self.urlscan_result_url = urlscan_result_url
        self.max_crawl_pages = max_crawl_pages
        self.enable_playwright = enable_playwright

        self.report = {
            "scan_timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "target_url": self.raw_url,
            "final_url": None,
            "redirect_chain": [],
            "domain_age_days": None,
            "registrar": None,
            "urlhaus_data": {},
            "suspicious_patterns": [],
            "detected_technologies": [],
            "crawled_pages": [],
            "external_scripts": [],
            "hidden_iframes": [],
            "playwright_data": {},
            "urlscan_data": {},
            "risk_verdict": "ZEMS RISKS"
        }

    @staticmethod
    def _clean_input_url(raw: str) -> str:
        """Iztīra Markdown saites [url](url), liekas atstarpes un biežākās protokola drukas kļūdas."""
        raw = raw.strip()
        md_match = re.match(r"^\[.*?\]\((https?://[^\s\)]+)\)$", raw)
        if md_match:
            raw = md_match.group(1)
        raw = raw.strip("[]()<>\"'")
        raw = re.sub(r"^(https?):[/\?]+", r"\1://", raw, flags=re.IGNORECASE)
        return raw

    def _add_technology(self, name: str, category: str = "", source: str = "Lokālā analīze"):
        """Pievieno atpazīto tehnoloģiju ar drošības un konteksta skaidrojumu, novēršot dublikātus."""
        if any(t["name"].lower().startswith(name.lower()) for t in self.report["detected_technologies"]):
            return

        kb_entry = None
        for kb_name, info in TECH_KNOWLEDGE_BASE.items():
            if kb_name.lower() in name.lower() or name.lower() in kb_name.lower():
                kb_entry = info
                break

        self.report["detected_technologies"].append({
            "name": f"{name} ({category})" if category else name,
            "source": source,
            "status": kb_entry["risk"] if kb_entry else "NEITRĀLS / PĀRBAUDĀMS",
            "explanation": kb_entry["explanation"] if kb_entry else "Standarta tīmekļa komponente vai bibliotēka."
        })

        if "Baidu" in name:
            msg = "KONTEKSTS: Atrasts Baidu Analytics (Ķīnas izsekošanas skripts)."
            if msg not in self.report["suspicious_patterns"]:
                self.report["suspicious_patterns"].append(msg)

    def check_domain_whois(self, domain: str):
        """Pārbauda domēna vecumu un reģistratoru (svaigi domēni = augsts risks)."""
        try:
            w = whois.whois(domain)
            creation = w.creation_date
            if isinstance(creation, list):
                creation = creation[0]
            if creation:
                if creation.tzinfo is None:
                    creation = creation.replace(tzinfo=timezone.utc)
                age = (datetime.now(timezone.utc) - creation).days
                self.report["domain_age_days"] = age
                if age < 30:
                    self.report["suspicious_patterns"].append(
                        f"KRITISKI: Domēns reģistrēts tikai pirms {age} dienām ({creation.strftime('%Y-%m-%d')})."
                    )
            self.report["registrar"] = w.registrar
            if w.registrar and any(k in str(w.registrar).lower() for k in ["yuqu", "alibaba", "west263", "xinnet"]):
                self.report["suspicious_patterns"].append(
                    f"KONTEKSTS: Reģistrators ({w.registrar}) bieži tiek izmantots masveida krāpniecisku domēnu reģistrācijai."
                )
        except Exception as e:
            self.report["suspicious_patterns"].append(f"Neizdevās nolasīt WHOIS datus: {e}")

    def check_urlhaus(self, root_domain: str):
        """Pārbauda pilno URL un domēnu abuse.ch URLhaus ļaunatūras datubāzē (bez API atslēgas)."""
        print("[*] Pārbaudu URLhaus (abuse.ch) draudu izlūkošanas datubāzi...")
        try:
            u_resp = requests.post(
                "https://urlhaus-api.abuse.ch/v1/url/",
                data={"url": self.raw_url},
                headers={"User-Agent": USER_AGENT},
                timeout=8
            )
            if u_resp.status_code == 200:
                u_json = u_resp.json()
                if u_json.get("query_status") == "ok":
                    threat = u_json.get("threat", "malware_download")
                    tags = ", ".join(u_json.get("tags") or [])
                    status = u_json.get("url_status", "unknown")
                    self.report["urlhaus_data"]["url_match"] = {
                        "status": status,
                        "threat": threat,
                        "tags": tags,
                        "reference": u_json.get("urlhaus_reference")
                    }
                    self.report["suspicious_patterns"].append(
                        f"KRITISKI (URLhaus): Saite ir reģistrēta kā ĻAUNATŪRAS avots ({threat} | Tagi: {tags})!"
                    )

            h_resp = requests.post(
                "https://urlhaus-api.abuse.ch/v1/host/",
                data={"host": root_domain},
                headers={"User-Agent": USER_AGENT},
                timeout=8
            )
            if h_resp.status_code == 200:
                h_json = h_resp.json()
                if h_json.get("query_status") == "ok":
                    url_count = h_json.get("url_count", 0)
                    self.report["urlhaus_data"]["host_match"] = {
                        "malicious_urls_count": url_count,
                        "reference": h_json.get("urlhaus_reference")
                    }
                    if int(url_count) > 0:
                        self.report["suspicious_patterns"].append(
                            f"KRITISKI (URLhaus): Uz domēna {root_domain} ir fiksētas {url_count} ļaunprātīgas saites!"
                        )

            if not self.report["urlhaus_data"]:
                self.report["urlhaus_data"] = {"status": "Nav atrasts URLhaus ļaunatūras sarakstos"}

        except Exception as e:
            self.report["urlhaus_data"] = {"error": f"URLhaus API savienojuma kļūda: {e}"}

    def _inspect_html_content(self, page_url: str, html: str, headers: dict):
        """Analizē vienas lapas HTML/JS saturu un galvenes (t.sk. Magecart, ClickFix, Conditional Redirect)."""
        if "cloudflare" in headers.get("Server", "").lower():
            self._add_technology("Cloudflare", "CDN / Proxy", "HTTP galvenes")

        for tech_name, info in TECH_KNOWLEDGE_BASE.items():
            for pat in info["patterns"]:
                if re.search(pat, html, re.IGNORECASE):
                    self._add_technology(tech_name, source=f"HTML ({urlparse(page_url).path or '/'})")
                    break

        soup = BeautifulSoup(html, "html.parser")
        path_label = urlparse(page_url).path or "/"

        for iframe in soup.find_all("iframe"):
            style = (iframe.get("style") or "").replace(" ", "").lower()
            width = str(iframe.get("width") or "")
            height = str(iframe.get("height") or "")
            src = iframe.get("src") or "inline"
            if "display:none" in style or "visibility:hidden" in style or width in ("0", "1") or height in ("0", "1"):
                if src not in self.report["hidden_iframes"]:
                    self.report["hidden_iframes"].append(src)
                    self.report["suspicious_patterns"].append(f"Atrasts slēpts <iframe> ({page_url}): {src}")

        js_injection_patterns = {
            r"\beval\s*\(": "Izmantota eval() funkcija (dinamiska koda izpilde)",
            r"\batob\s*\(": "Izmantota atob() (Base64 koda dekodēšana)",
            r"String\.fromCharCode": "Izmantota String.fromCharCode (simbolu maskēšana)",
            r"document\.write\s*\(": "Izmantota document.write() dinamiskai satura injekcijai",
            r"\\x[0-9a-fA-F]{2}\\x[0-9a-fA-F]{2}": "Atrastas heksadecimāli kodētas virknes (obfuskācija)",
            r"new\s+Image\s*\(\s*\)\.src\s*=": "Magecart pazīme: Datu nosūtīšana caur dinamisku attēla pieprasījumu (new Image().src)",
            r"(?:card|ccnum|cvv|expiry|payment).{0,80}(?:btoa|fetch|XMLHttpRequest)": "KRITISKI (Magecart): Aizdomīga maksājumu/karšu lauku nolasīšana un kodēšana",
            r"document\.referrer.{0,60}(?:google|bing|yahoo|yandex)": "Conditional Redirect pazīme: Pārbauda apmeklētāja izcelsmi (document.referrer) no meklētājprogrammām",
            r"navigator\.userAgent.{0,60}(?:android|iphone|mobile).{0,80}(?:location\.href|window\.location)": "Conditional Redirect pazīme: Pāradresē tikai mobilās ierīces uz citu adresi",
            r"navigator\.clipboard\.writeText": "ClickFix pazīme: Lapa mēģina automātiski iekopēt tekstu lietotāja starpliktuvē",
            r"(?:CoinHive|CryptoLoot|minero\.cc|WebAssembly\.instantiate)": "Cryptojacking pazīme: Kriptovalūtas ieguves vai WebAssembly skripts"
        }

        for script in soup.find_all("script"):
            src = script.get("src")
            if src:
                full_src = urljoin(page_url, src)
                if full_src not in self.report["external_scripts"]:
                    self.report["external_scripts"].append(full_src)
            elif script.string:
                code = script.string
                for pat, desc in js_injection_patterns.items():
                    if re.search(pat, code, re.IGNORECASE | re.DOTALL):
                        msg = f"JS koda analīze ({path_label}): {desc}"
                        if msg not in self.report["suspicious_patterns"]:
                            self.report["suspicious_patterns"].append(msg)

        for form in soup.find_all("form"):
            action = form.get("action") or ""
            if action.startswith("http://"):
                msg = f"Forma sūta datus pa nešifrētu HTTP ({page_url}): {action}"
                if msg not in self.report["suspicious_patterns"]:
                    self.report["suspicious_patterns"].append(msg)

        return soup

    def analyze_local_http_and_html(self):
        """Izseko pāradresācijas sākotnējam URL un analizē tā saturu."""
        try:
            resp = requests.get(
                self.raw_url,
                headers={"User-Agent": USER_AGENT},
                timeout=10,
                allow_redirects=True
            )
            self.report["final_url"] = resp.url
            self.report["redirect_chain"] = [
                f"{r.status_code} -> {r.url}" for r in resp.history
            ] + [f"{resp.status_code} -> {resp.url}"]

            if len(resp.history) > 2:
                self.report["suspicious_patterns"].append(
                    f"Aizdomīgi gara pāradresāciju ķēde ({len(resp.history)} lēcieni)."
                )

            self._inspect_html_content(resp.url, resp.text, resp.headers)

        except Exception as e:
            self.report["suspicious_patterns"].append(f"HTTP savienojuma kļūda: {e}")

    def crawl_domain(self, root_domain: str):
        """Rāpulis: izstaigā galvenā domēna sākumlapu, robots.txt, sitemap.xml un iekšējās apakšsaites."""
        base_url = f"https://{root_domain}"
        visited = set()
        queue = deque([base_url])

        for meta_path in ["/robots.txt", "/sitemap.xml"]:
            try:
                m_resp = requests.get(base_url + meta_path, headers={"User-Agent": USER_AGENT}, timeout=6)
                if m_resp.status_code == 200:
                    found_locs = re.findall(r"(?:Disallow:|Allow:|<loc>)\s*(https?://[^\s<]+|/[^\s<]*)", m_resp.text)
                    for loc in found_locs[:20]:
                        full_loc = urljoin(base_url, loc.strip())
                        if urlparse(full_loc).netloc.endswith(root_domain) and full_loc not in queue:
                            queue.append(full_loc)
            except Exception:
                pass

        print(f"[*] Rāpulis sāk izstaigāt domēnu {root_domain} (maks. {self.max_crawl_pages} lapas)...")

        while queue and len(visited) < self.max_crawl_pages:
            current_url = queue.popleft()
            normalized = current_url.split("#")[0].rstrip("/")
            if not normalized:
                normalized = base_url
            if normalized in visited:
                continue

            visited.add(normalized)

            try:
                resp = requests.get(current_url, headers={"User-Agent": USER_AGENT}, timeout=7, allow_redirects=True)
                content_type = resp.headers.get("Content-Type", "")
                title = ""

                if "text/html" in content_type:
                    soup = self._inspect_html_content(resp.url, resp.text, resp.headers)
                    if soup.title and soup.title.string:
                        title = soup.title.string.strip()[:70]

                    for a_tag in soup.find_all("a", href=True):
                        href = a_tag["href"].strip()
                        if href.startswith(("mailto:", "tel:", "javascript:")):
                            continue
                        next_url = urljoin(resp.url, href).split("#")[0]
                        next_parsed = urlparse(next_url)
                        if next_parsed.netloc == root_domain or next_parsed.netloc == f"www.{root_domain}":
                            if next_url.rstrip("/") not in visited and next_url not in queue:
                                queue.append(next_url)

                self.report["crawled_pages"].append({
                    "url": resp.url,
                    "status": resp.status_code,
                    "title": title or "(Nav virsraksta)"
                })

            except Exception as e:
                self.report["crawled_pages"].append({
                    "url": current_url,
                    "status": "ERR",
                    "title": str(e)[:60]
                })

    def run_dynamic_sandbox(self):
        """Palaiž Playwright (Headless Chromium) dinamiskajai uzvedības analīzei."""
        if not self.enable_playwright:
            self.report["playwright_data"] = {"info": "Dinamiskā pārlūka analīze izlaista (--fast režīms)."}
            return

        print("[*] Palaižu Playwright (Headless Chromium) izolēto pārlūka smilškasti...")
        scanner = DynamicSandboxScanner(self.raw_url, user_agent=USER_AGENT)
        pw_res = scanner.scan()
        self.report["playwright_data"] = pw_res

        for finding in pw_res.get("findings", []):
            if finding not in self.report["suspicious_patterns"]:
                self.report["suspicious_patterns"].append(finding)

    def query_urlscan(self):
        """Pārbauda urlscan.io (tiešo UUID saiti, publisko arhīvu vai iesniedz ar API atslēgu)."""
        if self.urlscan_result_url:
            uuid_match = re.search(r"([0-9a-fA-F-]{36})", self.urlscan_result_url)
            if uuid_match:
                uuid = uuid_match.group(1)
                try:
                    print(f"[*] Nolasu tiešo urlscan.io rezultātu (UUID: {uuid})...")
                    full_resp = requests.get(f"https://urlscan.io/api/v1/result/{uuid}/", headers={"User-Agent": USER_AGENT}, timeout=10)
                    if full_resp.status_code == 200:
                        self._parse_urlscan_full(full_resp.json(), uuid)
                        return
                except Exception as e:
                    self.report["urlscan_data"] = {"error": f"Neizdevās nolasīt UUID rezultātu: {e}"}
                    return

        domain = urlparse(self.raw_url).netloc.split(":")[0].replace("www.", "")

        if not self.urlscan_api_key:
            try:
                print("[*] Nav API atslēgas — pārbaudu publiskos urlscan.io arhīva datus...")
                search_url = f"https://urlscan.io/api/v1/search/?q=page.domain:*{domain}&size=1"
                s_resp = requests.get(search_url, headers={"User-Agent": USER_AGENT}, timeout=10)
                if s_resp.status_code == 200:
                    results = s_resp.json().get("results", [])
                    if results:
                        latest = results[0]
                        result_api = latest.get("result")
                        full_resp = requests.get(result_api, headers={"User-Agent": USER_AGENT}, timeout=10)
                        if full_resp.status_code == 200:
                            self._parse_urlscan_full(full_resp.json(), latest.get("_id"))
                            return
                self.report["urlscan_data"] = {
                    "info": "Domēns vēl nav atrasts urlscan.io publiskajā arhīvā (ja skenēji Unlisted režīmā, padod rezultāta saiti kā 2. argumentu)."
                }
            except Exception as e:
                self.report["urlscan_data"] = {"error": f"Kļūda lasot urlscan.io arhīvu: {e}"}
            return

        headers = {
            "API-Key": self.urlscan_api_key,
            "Content-Type": "application/json"
        }
        payload = {"url": self.raw_url, "visibility": "public"}

        try:
            print("[*] Nosūtu URL uz urlscan.io smilškasti...")
            sub = requests.post("https://urlscan.io/api/v1/scan/", headers=headers, json=payload, timeout=10)
            if sub.status_code not in (200, 201):
                self.report["urlscan_data"] = {"error": f"urlscan.io API kļūda ({sub.status_code}): {sub.text}"}
                return

            sub_data = sub.json()
            uuid = sub_data.get("uuid")
            result_api = sub_data.get("api")
            report_url = sub_data.get("result")

            print(f"[*] Skenēšana sākta (UUID: {uuid}). Gaidu rezultātus (15-25 sek.)...")
            for _ in range(12):
                time.sleep(3)
                res = requests.get(result_api, timeout=10)
                if res.status_code == 200:
                    self._parse_urlscan_full(res.json(), uuid)
                    return

            self.report["urlscan_data"] = {"warning": f"Skenēšana aizņēma pārāk ilgu laiku. Pārbaudi: {report_url}"}
        except Exception as e:
            self.report["urlscan_data"] = {"error": f"Kļūda sazinoties ar urlscan.io: {e}"}

    def _parse_urlscan_full(self, full: dict, uuid: str):
        """Izvelk strukturētus datus no urlscan.io JSON atbildes un pievieno tehnoloģiju skaidrojumus."""
        page = full.get("page", {})
        verdicts = full.get("verdicts", {}).get("overall", {})
        meta_processors = full.get("meta", {}).get("processors", {})

        wappa = meta_processors.get("wappa", {}).get("data", [])
        for t in wappa:
            app_name = t.get("app", "")
            cats = ", ".join(c.get("name", "") for c in t.get("categories", []))
            self._add_technology(app_name, cats, source="urlscan.io smilškaste")

        self.report["urlscan_data"] = {
            "report_link": f"https://urlscan.io/result/{uuid}/",
            "screenshot": f"https://urlscan.io/screenshots/{uuid}.png",
            "ip": page.get("ip"),
            "asn": f"{page.get('asn')} - {page.get('asnname')}",
            "country": page.get("country"),
            "server": page.get("server"),
            "malicious": verdicts.get("malicious", False),
            "score": verdicts.get("score", 0)
        }

        if verdicts.get("malicious"):
            self.report["suspicious_patterns"].append("URLSCAN.IO VERDIKTS: Vietne atzīmēta kā ĻAUNPRĀTĪGA!")

    def calculate_verdict(self):
        """Novērtē kopējo riska līmeni."""
        issues = self.report["suspicious_patterns"]
        if any("KRITISKI" in i or "ĻAUNPRĀTĪGA" in i or "ĻAUNATŪRAS" in i for i in issues):
            self.report["risk_verdict"] = "AUGSTS RISKS / IESPĒJAMA KRĀPNIECĪBA VAI ĻAUNATŪRA"
        elif len(issues) >= 2:
            self.report["risk_verdict"] = "VIDĒJS RISKS (Nepieciešama piesardzība)"
        elif len(issues) == 1:
            self.report["risk_verdict"] = "ZEMS / VIDĒJS RISKS"
        else:
            self.report["risk_verdict"] = "ZEMS RISKS"

    def run(self):
        parsed = urlparse(self.raw_url)
        domain = parsed.netloc.split(":")[0]
        root_domain = domain.replace("www.", "")

        print(f"\n🔍 Sāku saites analīzi: {self.raw_url}")
        self.check_domain_whois(root_domain)
        self.check_urlhaus(root_domain)
        self.analyze_local_http_and_html()
        self.crawl_domain(root_domain)
        self.run_dynamic_sandbox()
        self.query_urlscan()
        self.calculate_verdict()
        return self.report


def format_markdown_report(rep: dict) -> str:
    """Ģenerē strukturētu Markdown audita pārskatu eksportam."""
    lines = [
        "# 🛡️ Saites un Domēna Drošības Analīzes Pārskats",
        "",
        f"**Skenēšanas laiks:** `{rep.get('scan_timestamp', 'N/A')}`  ",
        f"**Sākotnējais URL:** `{rep['target_url']}`  ",
        f"**Gala URL:** `{rep['final_url']}`  ",
        f"**Riska Verdikts:** **{rep['risk_verdict']}**  ",
        f"**Domēna vecums:** `{rep['domain_age_days']} dienas` (Reģistrators: `{rep['registrar']}`)",
        "",
        "## ⚠️ Konstatētie riski un aizdomīgās pazīmes",
    ]

    if rep["suspicious_patterns"]:
        for item in rep["suspicious_patterns"]:
            lines.append(f"- **[!]** {item}")
    else:
        lines.append("- **[✓]** Tiešas ļaunprātīgas injekcijas netika atrastas.")

    lines.extend([
        "",
        "## ☣️ URLhaus (abuse.ch) Draudu Datubāze",
        "```json",
        json.dumps(rep["urlhaus_data"], indent=2, ensure_ascii=False),
        "```",
        "",
        "## 🔀 Pāradresāciju ķēde",
    ])
    for step in rep["redirect_chain"]:
        lines.append(f"- `{step}`")

    lines.extend([
        "",
        f"## 🕷️ Rāpuļa izstaigātās apakšlapas ({len(rep['crawled_pages'])})",
        "| Statuss | URL | Lapas virsraksts |",
        "| :--- | :--- | :--- |",
    ])
    for p in rep["crawled_pages"]:
        safe_title = str(p["title"]).replace("|", "\\|")
        lines.append(f"| `{p['status']}` | `{p['url']}` | {safe_title} |")

    lines.extend([
        "",
        "## 🧩 Detektētās tehnoloģijas un skaidrojums",
    ])
    if rep["detected_technologies"]:
        lines.append("| Tehnoloģija | Statuss | Avots | Skaidrojums |")
        lines.append("| :--- | :--- | :--- | :--- |")
        for tech in rep["detected_technologies"]:
            lines.append(f"| **{tech['name']}** | `{tech['status']}` | {tech['source']} | {tech['explanation']} |")
    else:
        lines.append("_Tehnoloģijas netika atpazītas._")

    if rep["playwright_data"]:
        pw = rep["playwright_data"]
        lines.extend([
            "",
            f"## 🎭 Playwright Dinamiskā Pārlūka Smilškaste (`{pw.get('platform', 'N/A')}`)",
        ])
        if pw.get("error"):
            lines.append(f"- **Kļūda:** {pw['error']}")
        elif pw.get("info"):
            lines.append(f"- {pw['info']}")
        else:
            lines.append(f"- **Renderētais URL:** `{pw.get('rendered_url')}`")
            lines.append(f"- **Lapas virsraksts:** `{pw.get('page_title')}`")
            ext_domains = ", ".join(pw.get("external_domains_contacted", [])) or "Nav"
            lines.append(f"- **Kontaktētie ārējie domēni:** `{ext_domains}`")
            if pw.get("suspicious_requests"):
                lines.append("- **Pārtvertie XHR/Fetch/POST pieprasījumi:**")
                for r in pw["suspicious_requests"]:
                    lines.append(f"  - `{r}`")
            if pw.get("downloads_triggered"):
                lines.append(f"- **Bloķētās automātiskās lejupielādes:** `{pw['downloads_triggered']}`")

    if rep["external_scripts"]:
        lines.extend([
            "",
            f"## 📜 Ārējie JavaScript resursi ({len(rep['external_scripts'])})",
        ])
        for s in rep["external_scripts"]:
            lines.append(f"- `{s}`")

    if rep["urlscan_data"]:
        lines.extend([
            "",
            "## 🌐 urlscan.io Smilškastes Dati",
            "```json",
            json.dumps(rep["urlscan_data"], indent=2, ensure_ascii=False),
            "```",
        ])

    return "\n".join(lines) + "\n"


def export_report(rep: dict, output_target: str):
    """Saglabā pārskatu .json, .md vai abos formātos (ja norādīts 'auto')."""
    if not output_target:
        return

    saved_files = []

    if output_target.lower() == "auto":
        os.makedirs("reports", exist_ok=True)
        domain = urlparse(rep["target_url"]).netloc.split(":")[0].replace("www.", "")
        safe_domain = re.sub(r"[^a-zA-Z0-9_-]", "_", domain) or "scan"
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        base_path = os.path.join("reports", f"{safe_domain}_{ts}")

        json_path = f"{base_path}.json"
        md_path = f"{base_path}.md"

        with open(json_path, "w", encoding="utf-8") as jf:
            json.dump(rep, jf, indent=2, ensure_ascii=False)
        with open(md_path, "w", encoding="utf-8") as mf:
            mf.write(format_markdown_report(rep))

        saved_files.extend([json_path, md_path])
    else:
        parent_dir = os.path.dirname(output_target)
        if parent_dir:
            os.makedirs(parent_dir, exist_ok=True)

        if output_target.lower().endswith(".md"):
            with open(output_target, "w", encoding="utf-8") as mf:
                mf.write(format_markdown_report(rep))
            saved_files.append(output_target)
        elif output_target.lower().endswith(".json"):
            with open(output_target, "w", encoding="utf-8") as jf:
                json.dump(rep, jf, indent=2, ensure_ascii=False)
            saved_files.append(output_target)
        else:
            # Ja lietotājs nav norādījis paplašinājumu, saglabājam abus formātus
            json_path = f"{output_target}.json"
            md_path = f"{output_target}.md"
            with open(json_path, "w", encoding="utf-8") as jf:
                json.dump(rep, jf, indent=2, ensure_ascii=False)
            with open(md_path, "w", encoding="utf-8") as mf:
                mf.write(format_markdown_report(rep))
            saved_files.extend([json_path, md_path])

    print("💾 Pārskats eksportēts:")
    for f in saved_files:
        print(f"   -> {f}")
    print()


def print_report(rep: dict):
    print("\n" + "=" * 75)
    print("🛡️  SAITES UN DOMĒNA DROŠĪBAS ANALĪZES PĀRSKATS")
    print("=" * 75)
    print(f"Sākotnējais URL : {rep['target_url']}")
    print(f"Gala URL        : {rep['final_url']}")
    print(f"Riska Verdikts  : {rep['risk_verdict']}")
    print(f"Domēna vecums   : {rep['domain_age_days']} dienas (Reģistrators: {rep['registrar']})")

    print("\n☣️  URLhaus (abuse.ch) Draudu Datubāze:")
    print(f"   {json.dumps(rep['urlhaus_data'], ensure_ascii=False)}")

    print("\n🔀 Pāradresāciju ķēde:")
    for step in rep["redirect_chain"]:
        print(f"   • {step}")

    print(f"\n🕷️  Rāpuļa izstaigātās apakšlapas ({len(rep['crawled_pages'])}):")
    for p in rep["crawled_pages"]:
        print(f"   [{p['status']}] {p['url']}  —  {p['title']}")

    print("\n⚠️  Konstatētie riski un aizdomīgās pazīmes:")
    if rep["suspicious_patterns"]:
        for item in rep["suspicious_patterns"]:
            print(f"   [!] {item}")
    else:
        print("   [✓] Tiešas ļaunprātīgas injekcijas netika atrastas.")

    print("\n🧩 Detektētās tehnoloģijas un to drošības skaidrojums:")
    if rep["detected_technologies"]:
        for tech in rep["detected_technologies"]:
            print(f"   • {tech['name']} [{tech['status']}] — Avots: {tech['source']}")
            print(f"     └─ {tech['explanation']}")
    else:
        print("   • Tehnoloģijas netika atpazītas (lapa atgrieza tukšu saturu vai 404/403).")

    if rep["playwright_data"]:
        pw = rep["playwright_data"]
        print(f"\n🎭 Playwright Dinamiskā Pārlūka Smilškaste (OS: {pw.get('platform', 'N/A')}):")
        if pw.get("error"):
            print(f"   [!] {pw['error']}")
        elif pw.get("info"):
            print(f"   • {pw['info']}")
        else:
            print(f"   • Renderētais URL   : {pw.get('rendered_url')}")
            print(f"   • Lapas virsraksts  : {pw.get('page_title')}")
            print(f"   • Ārējie domēni ({len(pw.get('external_domains_contacted', []))}): {', '.join(pw.get('external_domains_contacted', [])[:12]) or 'Nav'}")
            if pw.get("suspicious_requests"):
                print("   • Pārtvertie XHR/Fetch/POST pieprasījumi:")
                for r in pw["suspicious_requests"][:10]:
                    print(f"     └─ {r}")
            if pw.get("downloads_triggered"):
                print(f"   • Bloķētās automātiskās lejupielādes: {pw['downloads_triggered']}")

    if rep["external_scripts"]:
        print(f"\n📜 Ārējie JavaScript resursi ({len(rep['external_scripts'])}):")
        for s in rep["external_scripts"][:10]:
            print(f"   - {s}")

    if rep["urlscan_data"]:
        print("\n🌐 urlscan.io Smilškastes Dati:")
        print(json.dumps(rep["urlscan_data"], indent=2, ensure_ascii=False))
    print("=" * 75 + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Link Inspector — OSINT, pikšķerēšanas un ļaunatūras saišu analizators."
    )
    parser.add_argument("url", nargs="?", help="Pārbaudāmā saite (URL)")
    parser.add_argument("urlscan_result", nargs="?", default=None, help="Neobligāta urlscan.io rezultāta saite (UUID)")
    parser.add_argument("--fast", action="store_true", help="Izlaist Playwright pārlūka smilškasti ātrākai pārbaudei")
    parser.add_argument(
        "-o", "--output",
        default=None,
        help="Saglabāt pārskatu failā (.json, .md vai 'auto' mapē reports/)"
    )

    args = parser.parse_args()

    target = args.url.strip() if args.url else input("Ievadi pārbaudāmo saiti (URL): ").strip()

    analyzer = LinkAnalyzer(
        target,
        urlscan_result_url=args.urlscan_result,
        enable_playwright=not args.fast
    )
    result = analyzer.run()
    print_report(result)

    if args.output:
        export_report(result, args.output)