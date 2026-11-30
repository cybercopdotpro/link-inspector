import platform
from urllib.parse import urlparse

try:
    from playwright.sync_api import sync_playwright
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False


class DynamicSandboxScanner:
    """
    Izolēts Playwright (Headless Chromium) skeneris dinamiskai uzvedības analīzei.
    Pielāgots darbam macOS, Windows un Linux/Ubuntu vidēs.
    """

    def __init__(self, target_url: str, user_agent: str, timeout_ms: int = 15000):
        self.target_url = target_url
        self.user_agent = user_agent
        self.timeout_ms = timeout_ms

    def scan(self) -> dict:
        result = {
            "enabled": True,
            "platform": platform.system(),
            "rendered_url": None,
            "page_title": None,
            "external_domains_contacted": [],
            "suspicious_requests": [],
            "downloads_triggered": [],
            "dialogs_triggered": [],
            "dynamic_hidden_iframes": [],
            "findings": [],
            "error": None
        }

        if not PLAYWRIGHT_AVAILABLE:
            result["enabled"] = False
            result["error"] = "Playwright nav uzinstalēts (palaid: pip install playwright && playwright install chromium)."
            return result

        base_domain = urlparse(self.target_url).netloc.split(":")[0].replace("www.", "")

        # Starpplatformu Chromium palaišanas parametri (kritiski Linux/Ubuntu un Docker vidēm)
        launch_args = [
            "--disable-blink-features=AutomationControlled",
            "--disable-dev-shm-usage",
            "--no-sandbox",
            "--disable-setuid-sandbox"
        ]

        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True, args=launch_args)
                context = browser.new_context(
                    user_agent=self.user_agent,
                    viewport={"width": 1366, "height": 768},
                    ignore_https_errors=True,
                    accept_downloads=True
                )
                page = context.new_page()

                # 1. Pārtveram visus izejošos tīkla pieprasījumus
                def on_request(req):
                    req_url = req.url
                    req_domain = urlparse(req_url).netloc.split(":")[0].replace("www.", "")
                    if req_domain and req_domain != base_domain:
                        if req_domain not in result["external_domains_contacted"]:
                            result["external_domains_contacted"].append(req_domain)

                        # Fiksējam POST pieprasījumus vai XHR/Fetch uz ārējiem domēniem (iespējama datu eksfiltrācija)
                        if req.method == "POST" or req.resource_type in ("xhr", "fetch", "websocket"):
                            entry = f"[{req.method} / {req.resource_type.upper()}] -> {req_url[:120]}"
                            if entry not in result["suspicious_requests"]:
                                result["suspicious_requests"].append(entry)

                # 2. Pārtveram automātiskos failu lejupielādes mēģinājumus (drive-by download)
                def on_download(download):
                    fname = download.suggested_filename
                    d_url = download.url
                    download.cancel()  # Nekavējoties atceļam faila saglabāšanu diskā
                    result["downloads_triggered"].append(f"{fname} ({d_url})")
                    result["findings"].append(
                        f"KRITISKI (Playwright): Lapa mēģināja automātiski lejupielādēt failu '{fname}' no {d_url}!"
                    )

                # 3. Pārtveram uznirstošos JS paziņojumus (alert/prompt)
                def on_dialog(dialog):
                    msg = f"[{dialog.type}] {dialog.message[:100]}"
                    result["dialogs_triggered"].append(msg)
                    dialog.dismiss()

                page.on("request", on_request)
                page.on("download", on_download)
                page.on("dialog", on_dialog)

                # Ielādējam lapu un nogaidām, kamēr izpildās dinamiskie skripti
                page.goto(self.target_url, timeout=self.timeout_ms, wait_until="domcontentloaded")
                page.wait_for_timeout(3500)

                result["rendered_url"] = page.url
                result["page_title"] = page.title()

                # Pārbaudām, vai JS novirzīja uz pilnīgi citu domēnu pēc ielādes
                final_domain = urlparse(page.url).netloc.split(":")[0].replace("www.", "")
                if final_domain and final_domain != base_domain:
                    result["findings"].append(
                        f"KRITISKI (Playwright): JavaScript pēc lapas ielādes pāradresēja uz citu domēnu: {page.url}"
                    )

                # 4. Pārbaudām DOM pēc JS izpildes — vai parādījušies dinamiski slēptie <iframe>
                hidden_iframes = page.evaluate("""() => {
                    const frames = Array.from(document.querySelectorAll('iframe'));
                    return frames.filter(f => {
                        const style = window.getComputedStyle(f);
                        const rect = f.getBoundingClientRect();
                        return style.display === 'none' || style.visibility === 'hidden' || rect.width <= 1 || rect.height <= 1;
                    }).map(f => f.src || 'inline-iframe');
                }""")

                for src in hidden_iframes:
                    if src not in result["dynamic_hidden_iframes"]:
                        result["dynamic_hidden_iframes"].append(src)
                        result["findings"].append(
                            f"Playwright DOM: Atrasts dinamiski izveidots slēpts <iframe>: {src}"
                        )

                browser.close()

        except Exception as e:
            result["error"] = f"Playwright izpildes kļūda: {str(e)}"

        return result