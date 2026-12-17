#!/usr/bin/env python3
"""
PhishGuard India - Explainable Phishing URL & Email Analyzer
Focus: Indian bank / UPI / payment-brand impersonation.

Pure Python standard library (no pip installs needed).

Usage:
    python phishguard.py url "http://sbi-secure-login.xyz/verify?acct=1"
    python phishguard.py email sample_phish.eml
    python phishguard.py web            # opens web UI on http://127.0.0.1:8000
"""

import difflib
import html
import ipaddress
import re
import sys
from email import policy
from email.parser import BytesParser, Parser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import parse_qs, urlparse

# --------------------------------------------------------------------------
# Knowledge base
# --------------------------------------------------------------------------
# brand keyword -> set of official registered domains
BRANDS = {
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "sbicard.com"},
    "hdfc": {"hdfcbank.com", "hdfc.com", "hdfclife.com"},
    "icici": {"icicibank.com", "icicidirect.com", "iciciprulife.com"},
    "axis": {"axisbank.com"},
    "kotak": {"kotak.com", "kotakbank.com"},
    "paytm": {"paytm.com", "paytmbank.com"},
    "phonepe": {"phonepe.com"},
    "gpay": {"pay.google.com"},
    "googlepay": {"pay.google.com"},
    "bhim": {"bhimupi.org.in", "npci.org.in"},
    "npci": {"npci.org.in"},
    "irctc": {"irctc.co.in"},
    "amazon": {"amazon.in", "amazon.com"},
    "flipkart": {"flipkart.com"},
    "paypal": {"paypal.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com"},
    "google": {"google.com", "gmail.com"},
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly",
    "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "link", "work",
    "support", "zip", "mov", "icu", "cam", "rest", "buzz", "monster",
}

SUSPICIOUS_WORDS = [
    "login", "signin", "verify", "update", "secure", "account", "banking",
    "confirm", "suspend", "unlock", "kyc", "pan", "aadhaar", "reward",
    "refund", "wallet", "otp", "password", "bonus", "claim",
]

URGENCY_PHRASES = [
    "urgent", "immediately", "within 24 hours", "account will be blocked",
    "account suspended", "account has been suspended", "act now",
    "last warning", "final notice", "verify now", "kyc expired",
    "kyc update", "limited time", "expires today",
]

CREDENTIAL_PHRASES = [
    "password", "otp", "one time password", "cvv", "card number", "pin",
    "net banking", "netbanking", "upi pin", "aadhaar", "pan card",
]

DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".jar", ".msi", ".apk",
    ".html", ".htm", ".iso", ".lnk", ".ps1", ".hta",
}

LEET_MAP = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s",
                          "7": "t", "8": "b", "@": "a", "$": "s"})

SECOND_LEVEL_SUFFIXES = {"co", "com", "org", "net", "gov", "ac", "edu", "nic"}


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def registered_domain(host: str) -> str:
    """Return a best-effort registered domain (handles co.in, org.in, etc.)."""
    host = host.lower().strip(".")
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    if len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


class Report:
    """Collects score + human-readable reasons."""

    def __init__(self):
        self.score = 0
        self.reasons = []  # (points, text)

    def add(self, points: int, text: str):
        self.score += points
        self.reasons.append((points, text))

    @property
    def capped(self) -> int:
        return min(self.score, 100)

    @property
    def level(self) -> str:
        s = self.capped
        if s < 25:
            return "LOW"
        if s < 55:
            return "MEDIUM"
        return "HIGH"

    def to_dict(self):
        return {
            "score": self.capped,
            "level": self.level,
            "reasons": [{"points": p, "reason": t} for p, t in self.reasons],
        }


# --------------------------------------------------------------------------
# URL analysis
# --------------------------------------------------------------------------
def analyze_url(url: str) -> dict:
    r = Report()
    url = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url_for_parse = "http://" + url
        r.add(5, "No scheme given in URL (assumed http)")
    else:
        url_for_parse = url

    parsed = urlparse(url_for_parse)
    host = (parsed.hostname or "").lower()
    if not host:
        r.add(50, "URL has no valid hostname")
        return {"url": url, **r.to_dict()}

    reg = registered_domain(host)
    labels = host.split(".")
    tld = labels[-1]
    path_query = (parsed.path + "?" + parsed.query).lower()

    # 1. Transport
    if parsed.scheme == "http":
        r.add(10, "Uses insecure HTTP instead of HTTPS")

    # 2. Host-based checks
    if is_ip(host):
        r.add(25, "Host is a raw IP address instead of a domain name")
    if "@" in parsed.netloc:
        r.add(20, "'@' in the URL authority part can hide the real destination")
    if parsed.port and parsed.port not in (80, 443):
        r.add(10, f"Non-standard port in use ({parsed.port})")
    if host.startswith("xn--") or ".xn--" in host:
        r.add(20, "Punycode (xn--) domain: possible look-alike (homograph) attack")
    if reg in URL_SHORTENERS:
        r.add(15, f"URL shortener ({reg}) hides the final destination")
    if tld in SUSPICIOUS_TLDS:
        r.add(10, f"Top-level domain '.{tld}' is commonly abused in phishing")
    sub_count = max(len(labels) - len(reg.split(".")), 0)
    if sub_count >= 3:
        r.add(10, f"Too many subdomains ({sub_count})")
    if host.count("-") >= 2:
        r.add(8, "Domain contains multiple hyphens")
    if sum(c.isdigit() for c in host) >= 4 and not is_ip(host):
        r.add(6, "Domain contains many digits")
    if len(url) > 75:
        r.add(8, f"Very long URL ({len(url)} characters)")

    # 3. Keywords
    hits = [w for w in SUSPICIOUS_WORDS if w in host or w in path_query]
    if hits:
        pts = min(5 * len(hits), 20)
        r.add(pts, "Suspicious keywords in URL: " + ", ".join(hits[:6]))

    # 4. Redirect parameters
    qs = parse_qs(parsed.query)
    for k, vals in qs.items():
        for v in vals:
            if v.lower().startswith(("http://", "https://")):
                r.add(10, f"Query parameter '{k}' embeds another URL (open redirect pattern)")
                break

    # 5. Brand impersonation (India-focused)
    def normalize(text: str) -> str:
        return text.translate(LEET_MAP).replace("rn", "m").replace("vv", "w")

    # Collect all legitimate domains into a flat set so we can fast-exit
    # before any brand keyword / typosquatting check runs.
    all_official = {d for domains in BRANDS.values() for d in domains}

    normalized = normalize(host)
    tokens = [t for t in re.split(r"[-.]", normalize(reg.split(".")[0])) if t]
    flagged_brand = False
    if reg not in all_official:
        for brand, official in BRANDS.items():
            if brand in normalized:
                r.add(30, f"Impersonates '{brand}' but '{reg}' is not an official {brand} domain")
                flagged_brand = True
                break
            close = [t for t in tokens if len(brand) >= 4 and
                     0.8 <= difflib.SequenceMatcher(None, t, brand).ratio() < 1.0]
            if close:
                r.add(30, f"'{reg.split('.')[0]}' looks like a typo of '{brand}' (typosquatting)")
                flagged_brand = True
                break

    return {"url": url, "host": host, "registered_domain": reg,
            "brand_impersonation": flagged_brand, **r.to_dict()}


# --------------------------------------------------------------------------
# Email analysis
# --------------------------------------------------------------------------
class _LinkExtractor(HTMLParser):
    """Collect (href, visible_text) pairs from HTML."""

    def __init__(self):
        super().__init__()
        self.links = []
        self._href = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)


def _domain_of(addr_or_url: str) -> str:
    if "@" in addr_or_url and "://" not in addr_or_url:
        return addr_or_url.rsplit("@", 1)[-1].strip(">").lower()
    host = urlparse(addr_or_url if "://" in addr_or_url else "http://" + addr_or_url).hostname
    return (host or "").lower()


def analyze_email(raw: bytes | str) -> dict:
    r = Report()
    if isinstance(raw, str):
        msg = Parser(policy=policy.default).parsestr(raw)
    else:
        msg = BytesParser(policy=policy.default).parsebytes(raw)

    subject = str(msg.get("Subject", ""))
    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    from_dom = registered_domain(_domain_of(from_addr)) if from_addr else ""

    # --- Header checks ---
    if not from_addr:
        r.add(20, "Missing or malformed From address")

    for hdr, label, pts in (("Reply-To", "Reply-To", 20), ("Return-Path", "Return-Path", 10)):
        val = msg.get(hdr)
        if val:
            _, a = parseaddr(str(val))
            d = registered_domain(_domain_of(a)) if a else ""
            if d and from_dom and d != from_dom:
                r.add(pts, f"{label} domain ({d}) differs from From domain ({from_dom})")

    auth = str(msg.get("Authentication-Results", "")).lower()
    received_spf = str(msg.get("Received-SPF", "")).lower()
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"{mech}=(\w+)", auth)
        res = m.group(1) if m else None
        if mech == "spf" and not res and received_spf:
            res = received_spf.split()[0] if received_spf.split() else None
        if res in ("fail", "softfail", "permerror", "temperror"):
            r.add(15, f"{mech.upper()} check result: {res}")
        elif res in ("none", None) and auth:
            r.add(5, f"{mech.upper()} result missing or 'none'")

    # Display-name impersonation
    name_norm = (from_name or "").lower().translate(LEET_MAP)
    for brand, official in BRANDS.items():
        if brand in name_norm and from_dom and from_dom not in official:
            r.add(25, f"Display name claims '{brand}' but sender domain is {from_dom}")
            break

    # --- Body extraction ---
    text_body, html_body = "", ""
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            if part.get_content_disposition() == "attachment":
                continue
            try:
                if ctype == "text/plain":
                    text_body += part.get_content()
                elif ctype == "text/html":
                    html_body += part.get_content()
            except Exception:
                pass
    else:
        try:
            content = msg.get_content()
            if msg.get_content_type() == "text/html":
                html_body = content
            else:
                text_body = content
        except Exception:
            text_body = str(msg.get_payload())

    visible = (subject + " " + text_body + " " + re.sub(r"<[^>]+>", " ", html_body)).lower()

    # --- Language checks ---
    urg = [p for p in URGENCY_PHRASES if p in visible]
    if urg:
        r.add(min(5 * len(urg), 20), "Urgency / threat language: " + ", ".join(urg[:5]))
    cred = [p for p in CREDENTIAL_PHRASES if re.search(rf"\b{re.escape(p)}\b", visible)]
    if cred:
        r.add(min(5 * len(cred), 20), "Requests sensitive info: " + ", ".join(cred[:5]))

    # --- Link checks ---
    anchors = []
    if html_body:
        ex = _LinkExtractor()
        ex.feed(html_body)
        anchors = ex.links
    plain_urls = URL_RE.findall(text_body)
    all_urls = [a[0] for a in anchors if a[0] and a[0].lower().startswith("http")] + plain_urls
    all_urls = list(dict.fromkeys(all_urls))  # dedupe, keep order

    link_reports = []
    worst = 0
    for u in all_urls[:15]:
        ur = analyze_url(u)
        link_reports.append({"url": u, "score": ur["score"], "level": ur["level"]})
        worst = max(worst, ur["score"])
    if worst >= 25:
        r.add(min(worst // 2 + 10, 35), f"Contains link(s) with risky URL score (worst: {worst}/100)")

    for href, shown in anchors:
        if shown and re.search(r"[a-z0-9-]+\.[a-z]{2,}", shown.lower()) and href.lower().startswith("http"):
            shown_dom = registered_domain(_domain_of(shown.split()[0]))
            href_dom = registered_domain(_domain_of(href))
            if shown_dom and href_dom and shown_dom != href_dom:
                r.add(25, f"Link text shows '{shown_dom}' but actually goes to '{href_dom}'")
                break

    # --- Attachments ---
    for part in msg.iter_attachments():
        fn = (part.get_filename() or "").lower()
        if not fn:
            continue
        ext = "." + fn.rsplit(".", 1)[-1] if "." in fn else ""
        if re.search(r"\.(pdf|docx?|xlsx?|jpg|png|txt)\.(exe|scr|bat|js|vbs|html?)$", fn):
            r.add(30, f"Attachment '{fn}' uses a double extension to disguise its type")
        elif ext in DANGEROUS_EXTENSIONS:
            r.add(25, f"Attachment '{fn}' has a risky file type ({ext})")

    from_display = f"{from_name} <{from_addr}>" if from_name else from_addr
    return {
        "subject": subject,
        "from": from_display,
        "links_found": link_reports,
        **r.to_dict(),
    }


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------
def print_report(rep: dict):
    bar = "#" * (rep["score"] // 5) + "-" * (20 - rep["score"] // 5)
    print("=" * 62)
    for key in ("url", "subject", "from"):
        if key in rep:
            print(f"{key.capitalize():>8}: {rep[key]}")
    print(f"    Risk: [{bar}] {rep['score']}/100  ->  {rep['level']}")
    print("-" * 62)
    if not rep["reasons"]:
        print("  No suspicious indicators found.")
    for item in rep["reasons"]:
        print(f"  +{item['points']:<3} {item['reason']}")
    if rep.get("links_found"):
        print("-" * 62)
        print("  Links found:")
        for lnk in rep["links_found"]:
            print(f"    [{lnk['level']:<6} {lnk['score']:>3}] {lnk['url'][:70]}")
    print("=" * 62)
    print("Note: heuristic tool - a LOW score does not guarantee safety.")


# --------------------------------------------------------------------------
# Web UI (standard library only)
# --------------------------------------------------------------------------
PAGE = """<!doctype html><html><head><meta charset="utf-8">
<title>PhishGuard India</title>
<style>
body{font-family:system-ui,Arial,sans-serif;max-width:820px;margin:30px auto;padding:0 16px;color:#1b1b1f}
h1{margin-bottom:0}small{color:#666}
textarea,input[type=text]{width:100%;box-sizing:border-box;padding:10px;margin:6px 0;font-family:monospace}
button{padding:10px 18px;background:#0f62fe;color:#fff;border:0;border-radius:4px;cursor:pointer}
.box{border:1px solid #ddd;border-radius:6px;padding:14px;margin:16px 0}
.LOW{color:#0a7d33}.MEDIUM{color:#b26a00}.HIGH{color:#c0262d}
li{margin:4px 0}
</style></head><body>
<h1>PhishGuard India</h1>
<small>Explainable phishing URL &amp; email analyzer (bank / UPI impersonation focus)</small>
<div class="box"><form method="post"><h3>Check a URL</h3>
<input type="text" name="url" placeholder="http://sbi-secure-login.xyz/verify">
<button name="mode" value="url">Analyze URL</button></form></div>
<div class="box"><form method="post"><h3>Check an email (paste full raw source with headers)</h3>
<textarea name="email" rows="10" placeholder="From: ...&#10;Subject: ...&#10;&#10;Body"></textarea>
<button name="mode" value="email">Analyze Email</button></form></div>
<!--RESULT-->
<p><small>Heuristic tool for education. A low score does not guarantee safety.</small></p>
</body></html>"""
RESULT_SLOT = "<!--RESULT-->"


def render_result(rep: dict) -> str:
    esc = html.escape
    out = ['<div class="box"><h3>Result</h3>']
    for key in ("url", "subject", "from"):
        if key in rep:
            out.append(f"<div><b>{key.capitalize()}:</b> {esc(str(rep[key]))}</div>")
    out.append(f'<h2 class="{rep["level"]}">Risk: {rep["score"]}/100 - {rep["level"]}</h2><ul>')
    for item in rep["reasons"]:
        out.append(f"<li>+{item['points']} {esc(item['reason'])}</li>")
    if not rep["reasons"]:
        out.append("<li>No suspicious indicators found.</li>")
    out.append("</ul>")
    if rep.get("links_found"):
        out.append("<b>Links found:</b><ul>")
        for lnk in rep["links_found"]:
            out.append(f"<li>[{lnk['level']} {lnk['score']}] {esc(lnk['url'][:90])}</li>")
        out.append("</ul>")
    out.append("</div>")
    return "".join(out)


def run_web(port: int = 8000):
    import json
    import os
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from urllib.parse import parse_qs as pq

    _HERE = os.path.dirname(os.path.abspath(__file__))
    _INDEX = os.path.join(_HERE, "index.html")

    class Handler(BaseHTTPRequestHandler):
        def _send_bytes(self, data: bytes, content_type: str = "text/html; charset=utf-8", status: int = 200):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _send_json(self, obj: dict, status: int = 200):
            data = json.dumps(obj).encode("utf-8")
            self._send_bytes(data, "application/json; charset=utf-8", status)

        def do_GET(self):
            if os.path.exists(_INDEX):
                with open(_INDEX, "rb") as fh:
                    self._send_bytes(fh.read())
            else:
                # Fallback to built-in page if index.html is missing
                self._send_bytes(PAGE.replace(RESULT_SLOT, "").encode("utf-8"))

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            raw_body = self.rfile.read(length)
            content_type = self.headers.get("Content-Type", "")

            # JSON API endpoint used by index.html
            if self.path == "/api/analyze" and "application/json" in content_type:
                try:
                    payload = json.loads(raw_body.decode("utf-8", "replace"))
                    mode = payload.get("mode", "")
                    value = payload.get("value", "").strip()
                    if not value:
                        self._send_json({"error": "No input provided."}, 400)
                        return
                    if mode == "url":
                        self._send_json(analyze_url(value))
                    elif mode == "email":
                        self._send_json(analyze_email(value))
                    else:
                        self._send_json({"error": "Unknown mode."}, 400)
                except Exception as exc:
                    self._send_json({"error": str(exc)}, 500)
                return

            # Legacy form-POST fallback (keeps old curl / form usage working)
            form = pq(raw_body.decode("utf-8", "replace"))
            mode = form.get("mode", [""])[0]
            result = ""
            if mode == "url" and form.get("url", [""])[0].strip():
                result = render_result(analyze_url(form["url"][0]))
            elif mode == "email" and form.get("email", [""])[0].strip():
                result = render_result(analyze_email(form["email"][0]))
            self._send_bytes(PAGE.replace(RESULT_SLOT, result).encode("utf-8"))

        def log_message(self, *args):
            pass

    print(f"PhishGuard India running at http://127.0.0.1:{port}  (Ctrl+C to stop)")
    HTTPServer(("0.0.0.0", port), Handler).serve_forever()


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def main(argv):
    if len(argv) < 2 or argv[1] not in ("url", "email", "web"):
        print(__doc__)
        return 1
    mode = argv[1]
    if mode == "web":
        run_web(int(argv[2]) if len(argv) > 2 else 8000)
    elif mode == "url":
        if len(argv) < 3:
            print("Provide a URL.")
            return 1
        print_report(analyze_url(argv[2]))
    else:
        if len(argv) < 3:
            print("Provide path to a .eml file.")
            return 1
        with open(argv[2], "rb") as f:
            print_report(analyze_email(f.read()))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
