"""
config_updater.py
Tự động cập nhật keyword config từ các nguồn threat intelligence công khai.

Nguồn dữ liệu:
┌──────────────────┬────────────────────────────────────────────────────────┐
│ URL_SHORTENERS   │ github.com/PeterDaveHello/url-shorteners  (~500 mục)   │
│ BAD_TLDS         │ urlhaus-api.abuse.ch  (phân tích 1 000 URL gần nhất)   │
│ MAJOR_BRANDS     │ tranco-list.eu  Top-1 000 website toàn cầu             │
│ SUSPICIOUS_KWORD │ Thủ công (ngữ nghĩa — khó tự động hóa chính xác)      │
└──────────────────┴────────────────────────────────────────────────────────┘
"""

import io
import json
import sys
import zipfile
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

import requests
import tldextract


# ════════════════════════════════════════════════════════════════
# SEED DATA — Dữ liệu mặc định, luôn được merge vào kết quả fetch
# Dùng làm fallback khi mất mạng hoặc API lỗi.
# ════════════════════════════════════════════════════════════════

SEED_BAD_TLDS: set[str] = {
    # Freenom & Free TLDs
    'tk', 'ml', 'ga', 'cf', 'gq', 'fm', 'am',
    # Cheap / Abused TLDs
    'xyz', 'top', 'pw', 'club', 'work', 'zip', 'mov', 'country', 'stream',
    'online', 'site', 'store', 'fun', 'website', 'space', 'click', 'link',
    'gdn', 'buzz', 'rest', 'mom', 'boats', 'homes', 'yachts',
    # Geo TLDs thường dùng cho C&C / phishing
    'su', 'cc', 'nu', 'ws', 'tv', 'ru', 'cn',
}

SEED_SUSPICIOUS_KEYWORDS: list[str] = [
    # Auth & Account
    'login', 'signin', 'sign-in', 'logon', 'account', 'password', 'credential',
    'verify', 'verification', 'confirm', 'update', 'secure', 'security',
    # Urgency & Scam
    'suspended', 'blocked', 'locked', 'alert', 'warning', 'unusual', 'activity',
    'free', 'prize', 'winner', 'lucky', 'reward', 'bonus', 'claim', 'gift',
    # Finance & Crypto
    'bank', 'banking', 'wallet', 'crypto', 'bitcoin', 'airdrop', 'mint', 'nft',
    'metamask', 'binance', 'investment', 'refund', 'invoice', 'payment',
    # E-commerce & Delivery
    'tracking', 'delivery', 'customs', 'parcel', 'order', 'purchase',
    # Support
    'support', 'helpdesk', 'service', 'center', 'portal', 'help',
]

SEED_MAJOR_BRANDS: set[str] = {
    # Big Tech & Social
    'paypal', 'google', 'facebook', 'amazon', 'apple', 'microsoft', 'netflix',
    'instagram', 'twitter', 'ebay', 'dropbox', 'linkedin', 'adobe', 'tiktok',
    'github', 'discord', 'slack', 'zoom', 'skype', 'spotify', 'airbnb', 'uber',
    # VN E-commerce
    'shopee', 'lazada', 'tiki', 'sendo',
    # VN Banking & E-wallet
    'vietcombank', 'techcombank', 'bidv', 'agribank', 'vpbank', 'mbbank',
    'tpbank', 'sacombank', 'momo', 'zalopay', 'vnpay', 'vietinbank', 'acb', 'vib',
    # VN Telecom & Logistics
    'viettel', 'mobifone', 'vinaphone', 'vnpost', 'ghn', 'ghtk',
    # International Finance & Logistics
    'visa', 'mastercard', 'dhl', 'ups', 'fedex', 'usps',
    # Retail & Travel
    'walmart', 'target', 'booking', 'expedia', 'tripadvisor',
}

SEED_URL_SHORTENERS: set[str] = {
    'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd', 'buff.ly',
    'adf.ly', 'tiny.cc', 'rb.gy', 'shorturl.at', 'cutt.ly', 'short.io', 'v.gd',
    'clck.ru', 'lnk.to', 'rebrandly.com', 'shorte.st', 'bc.vc', 'soo.gd', 't.ly',
    'bl.ink', 'snip.ly', 'mcaf.ee', 'x.co', 'qps.ru',
}

# TLDs hợp pháp — loại trừ khỏi phân tích URLhaus để tránh false positive
_LEGIT_TLDS: set[str] = {
    'com', 'net', 'org', 'edu', 'gov', 'mil', 'int', 'io', 'co', 'app', 'dev', 'ai',
    'uk', 'de', 'fr', 'jp', 'au', 'ca', 'it', 'es', 'nl', 'se', 'no', 'ch',
    'at', 'be', 'fi', 'dk', 'sg', 'hk', 'kr', 'br', 'nz', 'ie', 'pt',
    'us', 'vn', 'th', 'my', 'id', 'ph', 'in', 'info', 'biz', 'me',
}


# ════════════════════════════════════════════════════════════════
class ConfigUpdater:
    """
    Fetch → Merge → Cache → Serve.

    Vòng đời cache (mặc định 7 ngày):
        [Cache hợp lệ] → đọc file JSON, trả ngay
        [Cache hết hạn] → fetch từ 3 nguồn → merge với seed → lưu JSON → trả
        [Fetch lỗi] → log cảnh báo → dùng seed cho nguồn đó, tiếp tục
        [Mọi thứ lỗi] → trả seed data nguyên vẹn, KHÔNG crash
    """

    _SHORTENERS_URL = (
        "https://raw.githubusercontent.com/"
        "PeterDaveHello/url-shorteners/master/list"
    )
    _URLHAUS_URL    = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
    _TRANCO_API     = "https://tranco-list.eu/api/lists/date/{date}"
    _TRANCO_DL      = "https://tranco-list.eu/download_daily/{list_id}"

    def __init__(
        self,
        cache_path: str = "keyword_cache.json",
        ttl_days: int   = 7,
        timeout: int    = 15,
    ):
        self.cache_path = Path(cache_path)
        self.ttl        = timedelta(days=ttl_days)
        self.timeout    = timeout
        self._session: requests.Session | None = None

    # ── HTTP Session ────────────────────────────────────────────
    @property
    def session(self) -> requests.Session:
        if self._session is None:
            s = requests.Session()
            s.headers["User-Agent"] = "URLAnalyzer/2.1 (threat-intel; python-requests)"
            self._session = s
        return self._session

    # ── Cache ───────────────────────────────────────────────────
    def _cache_valid(self) -> bool:
        if not self.cache_path.exists():
            return False
        try:
            raw = json.loads(self.cache_path.read_text(encoding="utf-8"))
            ts  = datetime.fromisoformat(raw["_updated_at"])
            return datetime.now() - ts < self.ttl
        except Exception:
            return False

    def _load_cache(self) -> dict:
        try:
            return json.loads(self.cache_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            self.cache_path.unlink(missing_ok=True)
            return {}

    def _save_cache(self, cfg: dict):
        cfg["_updated_at"] = datetime.now().isoformat()
        self.cache_path.write_text(
            json.dumps(cfg, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    # ── Fetch: URL Shorteners ───────────────────────────────────
    def _fetch_shorteners(self) -> set[str]:
        """~500 shortener domains từ community-maintained GitHub repo."""
        resp = self.session.get(self._SHORTENERS_URL, timeout=self.timeout)
        resp.raise_for_status()
        return {
            ln.strip().lower()
            for ln in resp.text.splitlines()
            if ln.strip() and not ln.startswith("#")
        }

    # ── Fetch: Bad TLDs (URLhaus) ────────────────────────────────
    def _fetch_bad_tlds(self) -> set[str]:
        """
        Phân tích 1 000 URL độc hại mới nhất từ URLhaus.
        TLD xuất hiện trong > 1.5% và KHÔNG phải TLD hợp pháp → đánh dấu xấu.
        """
        resp = self.session.post(self._URLHAUS_URL, timeout=self.timeout)
        resp.raise_for_status()

        counter: Counter = Counter()
        for entry in resp.json().get("urls", []):
            suffix = tldextract.extract(entry.get("url", "")).suffix.lower()
            if suffix:
                counter[suffix] += 1

        total = sum(counter.values()) or 1
        return {
            tld
            for tld, n in counter.items()
            if n / total > 0.015 and tld not in _LEGIT_TLDS
        }

    # ── Fetch: Brand Names (Tranco Top-1000) ────────────────────
    def _fetch_brands(self) -> set[str]:
        """
        Tranco Top-1000 website toàn cầu → extract tên miền làm brand list.
        Dùng 2-step: lấy list_id theo ngày → download CSV theo stream.
        """
        from datetime import timedelta as td

        # Thử ngày hôm nay, nếu chưa có thì thử hôm qua
        for delta in (0, 1, 2):
            date_str = (datetime.now() - td(days=delta)).strftime("%Y-%m-%d")
            resp = self.session.get(
                self._TRANCO_API.format(date=date_str), timeout=self.timeout
            )
            if resp.status_code == 200:
                list_id = resp.json().get("list")
                if list_id:
                    break
        else:
            raise RuntimeError("Không lấy được Tranco list ID")

        # Stream CSV, chỉ đọc 1 000 dòng đầu
        dl_resp = self.session.get(
            self._TRANCO_DL.format(list_id=list_id),
            timeout=self.timeout,
            stream=True,
        )
        dl_resp.raise_for_status()

        brands: set[str] = set()
        count = 0
        for raw_line in dl_resp.iter_lines(decode_unicode=True):
            if count >= 1_000:
                break
            parts = raw_line.strip().split(",")
            if len(parts) >= 2:
                extracted = tldextract.extract(parts[1].strip().lower())
                if extracted.domain and len(extracted.domain) >= 3:
                    brands.add(extracted.domain)
                    count += 1
        dl_resp.close()
        return brands

    # ── Main ─────────────────────────────────────────────────────
    def get_config(self, force: bool = False, verbose: bool = True) -> dict:
        """
        Trả về config đã merge (fetched + seed).
        Đọc cache nếu còn hợp lệ, ngược lại fetch mới.

        Args:
            force:   Bỏ qua cache, fetch mới hoàn toàn.
            verbose: In tiến trình (tắt khi được import bởi KeyWord_Config).
        """
        if not force and self._cache_valid():
            return self._load_cache()

        if verbose:
            print("  🌐  Cache hết hạn — đang fetch từ threat intelligence...\n")

        # Khởi tạo từ seed, sẽ merge thêm dữ liệu online
        cfg: dict = {
            "BAD_TLDS":            list(SEED_BAD_TLDS),
            "MAJOR_BRANDS":        list(SEED_MAJOR_BRANDS),
            "URL_SHORTENERS":      list(SEED_URL_SHORTENERS),
            "SUSPICIOUS_KEYWORDS": SEED_SUSPICIOUS_KEYWORDS,   # manual, không fetch
        }

        tasks = [
            ("URL Shorteners (GitHub)", self._fetch_shorteners, "URL_SHORTENERS"),
            ("Bad TLDs   (URLhaus)",    self._fetch_bad_tlds,   "BAD_TLDS"),
            ("Brands     (Tranco)",     self._fetch_brands,     "MAJOR_BRANDS"),
        ]

        for label, fn, key in tasks:
            seed_set = set(cfg[key])
            try:
                fetched   = fn()                    # trả về set[str]
                merged    = seed_set | fetched
                new_count = len(fetched - seed_set)
                cfg[key]  = list(merged)
                if verbose:
                    print(f"    ✅  {label:<28}  +{new_count:>3} mới   │  Tổng: {len(merged)}")
            except Exception as exc:
                if verbose:
                    print(f"    ⚠️   {label:<28}  Lỗi: {exc.__class__.__name__} — dùng seed")

        self._save_cache(cfg)

        if verbose:
            expire = datetime.now() + self.ttl
            print(f"\n  💾  Cache: {self.cache_path.resolve()}")
            print(f"  🕒  Hợp lệ đến: {expire.strftime('%d/%m/%Y %H:%M')}\n")

        return cfg


# ── Convenience wrapper ─────────────────────────────────────────
def get_config(
    force: bool   = False,
    verbose: bool = True,
    cache_path: str = "keyword_cache.json",
    ttl_days: int   = 7,
) -> dict:
    return ConfigUpdater(cache_path=cache_path, ttl_days=ttl_days).get_config(
        force=force, verbose=verbose
    )


# ── CLI: chạy trực tiếp để cập nhật thủ công ───────────────────
# Usage:
#   python config_updater.py           # Cập nhật nếu cache hết hạn
#   python config_updater.py --force   # Buộc fetch mới
if __name__ == "__main__":
    force_flag = "--force" in sys.argv or "-f" in sys.argv
    print("╔══════════════════════════════════════════════════╗")
    print("║   🔄  Keyword Config Auto-Updater                ║")
    print("╚══════════════════════════════════════════════════╝\n")
    if force_flag:
        print("  ⚡  Chế độ --force: bỏ qua cache cũ\n")

    result = get_config(force=force_flag, verbose=True)

    print("  📊  Kết quả cuối:")
    for key in ("BAD_TLDS", "MAJOR_BRANDS", "URL_SHORTENERS", "SUSPICIOUS_KEYWORDS"):
        print(f"      {key:<24} {len(result[key]):>4} mục")
