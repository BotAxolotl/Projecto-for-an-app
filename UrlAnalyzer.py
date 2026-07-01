"""
URL Security Analyzer
Công cụ phân tích và đánh giá mức độ rủi ro của URL
"""

from email.mime import text
import re
import math
import socket
import ipaddress
import requests
import tldextract
import whois
import Levenshtein

from urllib.parse import urlparse
from datetime import datetime
from collections import Counter
from KeyWord_Config import *

SAFE_PORTS = {80, 443, 8080, 8443}

# ──────────────────────────────────────────────
# LỚP PHÂN TÍCH CHÍNH
# ──────────────────────────────────────────────

class URLAnalyzer:
    def __init__(self, url: str):
        self.url = url.strip()
        self.risk_score = 0
        self.report = {
            "url": self.url,
            "features": {},
            "risk_score": 0,
            "verdict": "",
        }
        self._parsed = None
        self._extracted = None
        self._domain = None

    # ── Bước 0: Chuẩn hóa ─────────────────────
    def normalize_url(self):
        if not self.url.startswith(("http://", "https://")):
            self.url = "http://" + self.url

        self._parsed = urlparse(self.url)
        self._extracted = tldextract.extract(self.url)
        self._domain = self._extracted.top_domain_under_public_suffix

    def _add_score(self, points: int, reason: str = ""):
        """Cộng điểm rủi ro, có thể dùng để debug."""
        self.risk_score += points

    # ── Kiểm tra 1: Domain là địa chỉ IP ──────
    def check_ip_based(self):
        """URL dùng IP thay domain thường là dấu hiệu lừa đảo."""
        try:
            host = self._parsed.hostname or ""
            ipaddress.ip_address(host)
            self._add_score(20)
            self.report["features"]["is_ip"] = True
        except (ValueError, TypeError):
            self.report["features"]["is_ip"] = False

    # ── Kiểm tra 2: Tuổi domain (WHOIS) ───────
    def check_domain_age(self):
        """Domain mới tạo (< 30 ngày) rủi ro cao hơn."""
        try:
            w = whois.whois(self._domain)
            if w.creation_date:
                cd = w.creation_date
                creation_date = cd[0] if isinstance(cd, list) else cd
                age_days = (datetime.now() - creation_date).days
                self.report["features"]["domain_age_days"] = age_days
                if age_days < 30:
                    self._add_score(25)
                elif age_days < 240:
                    self._add_score(10)
            else:
                self._add_score(10)   # Ẩn WHOIS
                self.report["features"]["domain_age_days"] = "Ẩn"
        except Exception:
            self.report["features"]["domain_age_days"] = "Không tra được"
            self._add_score(5)  # Không tra được WHOIS

    # ── Kiểm tra 3: TLD đáng ngờ ──────────────
    def check_suspicious_tld(self):
        """Một số TLD miễn phí bị lạm dụng làm phishing."""
        suffix = self._extracted.suffix.lower()
        parts = suffix.split(".")
        real_tld = parts[-1]

        is_bad = real_tld in BAD_TLDS
        self.report["features"]["bad_tld"] = is_bad

        if is_bad:
            self._add_score(5)

        if ( is_bad and suffix.count(".") >= 1 
            and self._extracted.domain.lower() in MAJOR_BRANDS):
            self._add_score(20)  # TLD phụ (vd: .co.uk) có thể là dấu hiệu lừa đảo

    # ── Kiểm tra 4: Ký tự @ ───────────────────
    def check_at_symbol(self):
        """'http://user@evil.com' — trình duyệt đến evil.com, nhưng người dùng thấy 'user'."""
        has_at = "@" in self.url
        self.report["features"]["has_at_symbol"] = has_at
        if has_at:
            self._add_score(15)

    # ── Kiểm tra 5: Độ dài URL ────────────────
    def check_url_length(self):
        """URL dài thường cố ý che giấu đích thực sự."""
        length = len(self.url)
        self.report["features"]["url_length"] = length
        if length > 100:
            self._add_score(15)
        elif length > 75:
            self._add_score(7)

    # ── Kiểm tra 6: HTTPS ─────────────────────
    def check_https(self):
        """HTTP không mã hóa — phishing thường dùng HTTP hoặc giả HTTPS."""
        is_https = self.url.startswith("https://")
        self.report["features"]["uses_https"] = is_https
        if not is_https:
            self._add_score(10)

    # ── Kiểm tra 7: Từ khóa đáng ngờ ─────────
    def check_suspicious_keywords(self):
        """Phishing thường chứa từ như 'login', 'verify', tên ngân hàng..."""
        url_lower = self.url.lower()
        found = [kw for kw in SUSPICIOUS_KEYWORDS if kw in url_lower]
        self.report["features"]["suspicious_keywords"] = found
        if found:
            self._add_score(min(len(found) * 5, 20))

    # ── Kiểm tra 8: Số lượng subdomain ────────
    def check_subdomain_count(self):
        """'secure.login.paypal.evil.com' — nhiều subdomain để đánh lừa."""
        sub = self._extracted.subdomain
        count = len(sub.split(".")) if sub else 0
        self.report["features"]["subdomain_count"] = count
        if count >= 3:
            self._add_score(15)
        elif count == 2:
            self._add_score(5)

    # ── Kiểm tra 9: Dấu gạch ngang ───────────
    def check_hyphen_count(self):
        """'pay-pal-secure-login.com' — nhiều gạch ngang là dấu hiệu phishing."""
        count = self._extracted.domain.count("-")
        self.report["features"]["hyphen_count"] = count
        if count >= 3:
            self._add_score(15)
        elif count >= 1:
            self._add_score(5)

    # ── Kiểm tra 10: Entropy domain ───────────
    def check_domain_entropy(self):
        """Domain ngẫu nhiên (malware C&C) có entropy cao."""
        domain = self._extracted.domain
        if not domain:
            return
        freq = Counter(domain)
        n = len(domain)
        entropy = -sum((c / n) * math.log2(c / n) for c in freq.values())
        self.report["features"]["domain_entropy"] = round(entropy, 2)
        if entropy > 3.8:
            self._add_score(5)
        elif entropy > 4.0:
            self._add_score(10)


    # ── Kiểm tra 11: DNS resolution ───────────
    def check_dns_resolution(self):
        """Domain không phân giải được — có thể đã bị gỡ hoặc giả."""
        try:
            ip = socket.gethostbyname(self._domain)
            self.report["features"]["dns_resolved"] = True
            self.report["features"]["resolved_ip"] = ip
        except socket.gaierror:
            self._add_score(20)
            self.report["features"]["dns_resolved"] = False
            self.report["features"]["resolved_ip"] = None

    # ── Kiểm tra 12: Port bất thường ──────────
    def check_port(self):
        """Port lạ (vd: :8888) thường dùng cho C&C hoặc proxy."""
        port = self._parsed.port
        unusual = port not in SAFE_PORTS if port else False
        self.report["features"]["unusual_port"] = port if unusual else None
        if unusual:
            self._add_score(10)

    # ── Kiểm tra 13: URL Shortener ────────────
    def check_url_shortener(self):
        """URL rút gọn che giấu đích thực — không thể đánh giá an toàn."""
        is_short = self._domain.lower() in URL_SHORTENERS
        self.report["features"]["is_url_shortener"] = is_short
        if is_short:
            self._add_score(15)

    # ── Kiểm tra 14: Ký tự đặc biệt ──────────
    def check_special_chars(self):
        """Mã hóa % và double-slash dùng để bypass bộ lọc."""
        pct = self.url.count("%")
        self.report["features"]["percent_encoded_chars"] = pct
        if pct > 5:
            self._add_score(15)
        elif pct > 2:
            self._add_score(7)

        has_dbl = "//" in self._parsed.path
        self.report["features"]["double_slash_in_path"] = has_dbl
        if has_dbl:
            self._add_score(5)

    # ── Kiểm tra 15: Giả mạo thương hiệu ─────
    def check_brand_impersonation(self):
        """Phát hiện giả mạo thương hiệu qua Domain (Typo) và Path (GitHub Pages, Vercel...)."""
        real_domain = self._extracted.domain.lower()
        tokens = re.split(r"[-_.]", real_domain)
        tokens.append(real_domain) 
        # Thêm domain chính vào danh sách token
        path = self._parsed.path.lower()
        
        # 0. Whitelist: Nếu domain chính chủ là thương hiệu -> Bỏ qua
        if real_domain in MAJOR_BRANDS:
            self.report["features"]["brand_impersonation"] = None
            return

        impersonated = None
        reason = ""
        
         # 1. Kiểm tra Typo-squatting trên Domain (Dùng Levenshtein)
        for candidate in tokens:
            candidate = candidate.replace("-", "").replace("_", "")

            for brand in MAJOR_BRANDS:
                if len(brand) < 4: continue
                distance = Levenshtein.distance(candidate, brand)

             # 1. Sai 1 ký tự (paypa1) hoặc sai 2 ký tự với brand dài (g00gle)
                if distance == 1:
                    impersonated = brand
                    reason = "Typo-squatting (Sai 1 ký tự)"
                    break

                if distance == 2 and len(brand) >= 6:
                 impersonated = brand
                 reason = "Typo-squatting sai 2 ký tự"
                 break
                
             # 2. thiếu 1 ký tự (paypa -> paypal)
                for i in range(len(brand)):
                    missing = brand[:i] + brand[i+1:]

                    if candidate == missing:
                        impersonated = brand
                        reason = "Thiếu 1 ký tự"
                        break
                if impersonated:
                 break

             # 3. Thừa 1 ký tự (paypall -> paypal)
                if len(candidate) == len(brand) + 1:

                    for i in range(len(candidate)):
                     extra = candidate[:i] + candidate[i+1:]

                     if extra == brand:
                         impersonated = brand
                         reason = "Thừa 1 ký tự"
                         break
                    if impersonated:
                        break

             # 4. Brand ghép với từ khác (paypalsecure -> paypal)
                if candidate.startswith(brand) and candidate != brand:
                    impersonated = brand
                    reason = "ghép thêm sau thương hiệu"
                    break
                if candidate.endswith(brand) and candidate != brand:
                    impersonated = brand
                    reason = "ghép thêm trước thương hiệu"
                    break

                if brand in candidate and candidate != brand:
                    if len(candidate) >= len(brand) + 2:
                        impersonated = brand
                        reason = "tên thương hiệu bị chèn thêm"
                        break
                    break
             # 5. Tương đồng cao (Levenshtein ratio > 0.8)
                ratio = Levenshtein.ratio(candidate, brand)
                if ratio > 0.8 and candidate != brand:
                    impersonated = brand
                    reason = f"tương đồng {ratio:.2f} với thương hiệu"
                    break
            if impersonated:
                break

        if impersonated:
            self.report["features"]["brand_impersonation"] = f"{impersonated} ({reason})"


        # 2. Kiểm tra brand xuất hiện trong PATH (Rất quan trọng với GitHub Pages, Vercel...)
        if not impersonated and path:
            path_tokens = re.split(r"[-_/\.]", path)
            for brand in MAJOR_BRANDS:
                if len(brand) < 4: continue
                # Kiểm tra brand nằm tách biệt trong path (vd: /amazon-clone -> tokens: ['', 'amazon', 'clone'])
                if brand in path_tokens:
                    impersonated = brand
                    reason = f"Chứa trong đường dẫn {path}"
                    break
                # Kiểm tra brand dính liền trong path (vd: /login-amazon-secure)
                elif len(brand) >= 4 and (f"-{brand}-" in path or f"/{brand}-" in path or path.endswith(f"-{brand}")):
                    impersonated = brand
                    reason = f"Dính liền trong đường dẫn {path}"
                    break

        # 3. Kiểm tra brand xuất hiện trong DOMAIN (Logic cũ: chèn từ khóa, dính liền)
        if not impersonated:
            tokens = re.split(r"[-_.]", real_domain)

            for brand in MAJOR_BRANDS:
                if len(brand) < 4: continue

                if brand in tokens:
                    impersonated = brand
                    reason = "Chèn từ khóa vào domain"
                    break
                
                if (real_domain.startswith(brand) 
                                        or real_domain.endswith(brand)):
                    impersonated = brand
                    reason = "Dính liền vào domain"
                    break

                if brand in real_domain and real_domain != brand:
                    impersonated = brand
                    reason = "chứa thương hiệu trong domain"
                    break

        if impersonated:
         self._add_score(20)
         self.report["features"]["brand_impersonation"] = f"{impersonated} ({reason})"
        else:
         self.report["features"]["brand_impersonation"] = None

    # ── Kiểm tra 16: VirusTotal API ───────────
    def query_virustotal(self, api_key: str):
        """Tra cứu database VirusTotal — cần API key miễn phí từ virustotal.com."""
        import base64
        try:
            url_id = base64.urlsafe_b64encode(self.url.encode()).rstrip(b"=").decode()
            resp = requests.get(
                f"https://www.virustotal.com/api/v3/urls/{url_id}",
                headers={"x-apikey": api_key, "accept": "application/json"},
                timeout=10,
            )
            if resp.status_code == 200:
                stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
                malicious  = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                self.report["features"]["vt_malicious"]  = malicious
                self.report["features"]["vt_suspicious"] = suspicious
                if malicious > 3:
                    self._add_score(80)
                elif malicious > 0:
                    self._add_score(60)
                elif suspicious > 0:
                    self._add_score(20)
            elif resp.status_code == 404:
                self.report["features"]["vt_malicious"] = "Chưa có dữ liệu"
            elif resp.status_code == 401:
                self.report["features"]["vt_malicious"] = "API key không hợp lệ"
            else:
                self.report["features"]["vt_malicious"] = f"HTTP {resp.status_code}"
        except requests.RequestException as e:
            self.report["features"]["vt_malicious"] = f"Lỗi kết nối: {e}"

    # ── Kiểm tra 17: Nhiều thương hiệu xuất hiện ─────
    def check_multiple_brands(self):
     """Phát hiện URL chứa nhiều tên thương hiệu khác nhau."""
     text = (
        self._extracted.subdomain.lower() + "." +
        self._extracted.domain.lower() +
        self._parsed.path.lower()
     )

     brands_found = []
     for brand in MAJOR_BRANDS:
        if brand in text:
            brands_found.append(brand)

        brands_found = list(set(brands_found))

        if len(brands_found) >= 2:
            self._add_score(20)
            self.report["features"]["multiple_brands"] = brands_found
        else:
            self.report["features"]["multiple_brands"] = None

    # ── Hàm chính ─────────────────────────────
    def analyze(self, vt_api_key: str = None) -> dict:
        self.normalize_url()

        checks = [
            ("Kiểm tra địa chỉ IP",        self.check_ip_based),
            ("Tra cứu tuổi domain (WHOIS)", self.check_domain_age),
            ("Kiểm tra TLD",               self.check_suspicious_tld),
            ("Kiểm tra ký tự @",           self.check_at_symbol),
            ("Kiểm tra độ dài URL",        self.check_url_length),
            ("Kiểm tra HTTPS",             self.check_https),
            ("Tìm từ khóa đáng ngờ",       self.check_suspicious_keywords),
            ("Đếm subdomain",              self.check_subdomain_count),
            ("Đếm dấu gạch ngang",         self.check_hyphen_count),
            ("Tính entropy domain",        self.check_domain_entropy),
            ("Kiểm tra DNS",               self.check_dns_resolution),
            ("Kiểm tra port",              self.check_port),
            ("Phát hiện URL shortener",    self.check_url_shortener),
            ("Kiểm tra ký tự mã hóa",      self.check_special_chars),
            ("Phát hiện giả mạo thương hiệu", self.check_brand_impersonation),
            ("Phát hiện nhiều thương hiệu", self.check_multiple_brands),
        ]

        total = len(checks) + (1 if vt_api_key else 0)
        for i, (label, fn) in enumerate(checks, 1):
            print(f"  [{i:02d}/{total}] {label}...", end="\r")
            fn()

        if vt_api_key:
            print(f"  [{total:02d}/{total}] Truy vấn VirusTotal...   ", end="\r")
            self.query_virustotal(vt_api_key)
     # ===== CỘNG ĐIỂM THEO TỔ HỢP =====

        f = self.report["features"]

        # Brand + TLD xấu
        if f.get("brand_impersonation") and f.get("bad_tld"):
         self._add_score(15)

        # Brand + nhiều subdomain
        if f.get("brand_impersonation") and f.get("subdomain_count", 0) >= 3:
            self._add_score(10)

        # HTTP + keyword đáng ngờ
        if (not f.get("uses_https")) and len(f.get("suspicious_keywords", [])) >= 2:
         self._add_score(10)

        # IP + URL dài
        if f.get("is_ip") and f.get("url_length", 0) > 100:
            self._add_score(10)

        # URL shortener + keyword
        if f.get("is_url_shortener") and len(f.get("suspicious_keywords", [])) >= 1:
         self._add_score(10)
  
    # ================================    

        print(" " * 55, end="\r")   # Xóa dòng tiến trình

        self.risk_score = min(self.risk_score, 100)
        self.report["risk_score"] = self.risk_score

        if self.risk_score <= 20:
            self.report["verdict"] = "🟢 AN TOÀN"
        elif self.risk_score <= 50:
            self.report["verdict"] = "🟡 CẦN CẢNH GIÁC"
        else:
            self.report["verdict"] = "🔴 NGUY HIỂM / LỪA ĐẢO"

        return self.report
# ────────────────────────────────────────────── 
# IN BÁO CÁO
# ──────────────────────────────────────────────
_FEATURE_META = {
    # key: (nhãn hiển thị, ngưỡng rủi ro)
    "is_ip":                   ("Domain là địa chỉ IP",           lambda v: v is True),
    "domain_age_days":         ("Tuổi domain (ngày)",             lambda v: isinstance(v, int) and v < 180),
    "bad_tld":                 ("TLD đáng ngờ",                   lambda v: v is True),
    "has_at_symbol":           ("Có ký tự @",                     lambda v: v is True),
    "url_length":              ("Độ dài URL",                      lambda v: isinstance(v, int) and v > 75),
    "uses_https":              ("Dùng HTTPS",                     lambda v: v is False),
    "suspicious_keywords":     ("Từ khóa đáng ngờ",               lambda v: bool(v)),
    "subdomain_count":         ("Số subdomain",                    lambda v: isinstance(v, int) and v >= 2),
    "hyphen_count":            ("Dấu gạch ngang trong domain",    lambda v: isinstance(v, int) and v >= 1),
    "domain_entropy":          ("Entropy domain (> 3.6 = đáng ngờ)",   lambda v: isinstance(v, float) and v > 3.8),
    "dns_resolved":            ("DNS phân giải được",             lambda v: v is False),
    "resolved_ip":             ("IP phân giải",                   lambda v: False),
    "unusual_port":            ("Port bất thường",                lambda v: v is not None),
    "is_url_shortener":        ("URL rút gọn",                    lambda v: v is True),
    "percent_encoded_chars":   ("Ký tự % encoded",                lambda v: isinstance(v, int) and v > 2),
    "double_slash_in_path":    ("Double-slash trong path",        lambda v: v is True),
    "brand_impersonation":     ("Giả mạo thương hiệu",            lambda v: bool(v)),
    "multiple_brands":         ("Nhiều thương hiệu xuất hiện",     lambda v: bool(v)),
    "vt_malicious":            ("VirusTotal — Engine độc hại",    lambda v: isinstance(v, int) and v > 0),
    "vt_suspicious":           ("VirusTotal — Engine ngờ vực",   lambda v: isinstance(v, int) and v > 0),
}


def _icon(key: str, value) -> str:
    meta = _FEATURE_META.get(key)
    if meta is None:
        return "ℹ️ "
    _, is_risky = meta
    if key == "dns_resolved":
        return "✅" if value else "❌"
    if key == "uses_https":
        return "✅" if value else "⚠️ "
    if key == "brand_impersonation" and value:
        return "🚨"
    if key in ("vt_malicious", "vt_suspicious") and isinstance(value, int) and value > 0:
        return "🚨"
    return "⚠️ " if is_risky(value) else "✅"


def print_report(report: dict):
    W = 56
    print("\n" + "═" * W)
    print("     📊  BÁO CÁO PHÂN TÍCH URL BẢO MẬT")
    print("═" * W)
    print(f"  🔗  {report['url']}")
    print(f"  🎯  Kết quả  : {report['verdict']}")

    score = report["risk_score"]
    bar_filled = int(score / 5)
    bar = "█" * bar_filled + "░" * (20 - bar_filled)
    print(f"  📈  Rủi ro   : {score:3d}/100  [{bar}]")
    print("─" * W)
    print("  📋  Chi tiết từng kiểm tra:")
    print()

    for key, value in report.get("features", {}).items():
        label = _FEATURE_META.get(key, (key,))[0]
        icon  = _icon(key, value)
        # Format giá trị hiển thị
        if isinstance(value, list):
            display = ", ".join(value) if value else "Không có"
        elif value is None:
            display = "—"
        else:
            display = str(value)
        print(f"    {icon}  {label:<38} {display}")

    print("═" * W)
    print()    


# ──────────────────────────────────────────────
# MAIN
# ──────────────────────────────────────────────
if __name__ == "__main__":
    print("╔══════════════════════════════════════════╗")
    print("║  🔍   Công cụ Phân tích URL Bảo mật      ║")
    print("╚══════════════════════════════════════════╝\n")

    target_url = input("  Nhập URL cần kiểm tra : ").strip()
    if not target_url:
        print("  ❌  URL không được để trống.")
        exit(1)

    vt_key = input("  VirusTotal API key     : ",).strip() or None
    if not vt_key:
        print("  ℹ️   Bỏ qua VirusTotal (không có API key).")

    print("\n  🔄  Đang phân tích...\n")
    analyzer = URLAnalyzer(target_url)
    result   = analyzer.analyze(vt_api_key=vt_key)
    print_report(result)
