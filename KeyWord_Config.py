# ──────────────────────────────────────────────
# CẤU HÌNH
# ──────────────────────────────────────────────}
# ── 1. BAD_TLDS: Bổ sung các TLD giá rẻ, TLD miễn phí và Geo-TLD hay bị abuse ──
BAD_TLDS = {
    # Freenom & Free TLDs
    'tk', 'ml', 'ga', 'cf', 'gq', 'fm', 'am',
    # Cheap / Abused TLDs (Rất rẻ, hacker mua số lượng lớn)
    'xyz', 'top', 'pw', 'club', 'work', 'zip', 'mov', 'country', 'stream',
    'online', 'site', 'store', 'fun', 'website', 'space', 'click', 'link',
    'gdn', 'buzz', 'rest', 'mom', 'boats', 'homes', 'yachts',
    # Geo TLDs thường bị abuse làm C&C hoặc phishing
    'su', 'cc', 'nu', 'ws', 'tv', 'ru', 'cn',
    # Các TLD khác bị abuse nhiều
    'py', 'la', 'to', 'bz', 'ag', 'gd', 'ms', 'sx', 'vc', 'sh', 'io',
}

# ── 2. SUSPICIOUS_KEYWORDS: Bổ sung nhóm Crypto, Urgency, Shipping ──
SUSPICIOUS_KEYWORDS = [
    # Auth & Account (Cơ bản)
    'login', 'signin', 'sign-in', 'logon', 'account', 'password', 'credential',
    'verify', 'verification', 'confirm', 'update', 'secure', 'security',
    # Urgency & Scam (Tạo sự hoảng loạn để nạn nhân bấm vội)
    'suspended', 'blocked', 'locked', 'alert', 'warning', 'unusual', 'activity',
    'free', 'prize', 'winner', 'lucky', 'reward', 'bonus', 'claim', 'gift',
    # Finance & Crypto (Trend lừa đảo ví điện tử, airdrop giả)
    'bank', 'banking', 'wallet', 'crypto', 'bitcoin', 'airdrop', 'mint', 'nft',
    'metamask', 'binance', 'investment', 'refund', 'invoice', 'payment',
    # E-commerce & Delivery (Lừa đảo ship COD, nhận quà, hoàn tiền)
    'tracking', 'delivery', 'customs', 'parcel', 'order', 'purchase', 'refund',
    # Generic Support
    'support', 'helpdesk', 'service', 'center', 'portal', 'help',
    # Miscellaneous
    'update', 'upgrade', 'download', 'install', 'setup', 'activate', 'activation',
    'community', 'forum', 'blog', 'news', 'media', 'press', 'event', 'conference',

]

# ── 3. MAJOR_BRANDS: Bổ sung sàn TMĐT, Ví điện tử, Cơ quan nhà nước VN ──
MAJOR_BRANDS = [
    # Tech & Social Global
    'paypal', 'google', 'facebook', 'amazon', 'apple', 'microsoft', 'netflix',
    'instagram', 'twitter', 'ebay', 'dropbox', 'linkedin', 'adobe', 'tiktok', 'github', 
    'discord', 'slack', 'zoom', 'skype', 'spotify', 'airbnb', 'uber','github', 'whatsapp', 
    'telegram', 'reddit', 'pinterest', 'snapchat', 'quora',
    # VN E-commerce & Services
    'shopee', 'lazada', 'tiki', 'sendo', 'tiktokshop',
    # VN Finance & E-wallet (Nhóm bị giả mạo nhiều nhất)
    'vietcombank', 'techcombank', 'bidv', 'agribank', 'vpbank', 'mbbank', 'tpbank', 'sacombank',
    'momo', 'zalopay', 'vnpay', 'vietinbank', 'acb', 'vib', 'hdbsaison', 'fecredit',
    # VN Telecom & Delivery
    'viettel', 'mobifone', 'vinaphone', 'vnpost', 'ghn', 'ghtk', 'j&t',
    # Gov & Authority (Giả mạo cơ quan nhà nước, phạt nguội, thuế)
    'gov', 'bocongthuong', 'thue', 'haisan', 'baohiemxahoi', 'cybersecurity', 'phatnguoi',
    # INTERNATIONAL BRANDS (Các thương hiệu quốc tế nổi tiếng)
    'visa', 'mastercard', 'americanexpress', 'dhl', 'ups', 'fedex', 'usps', 'amazonprime', 'netflix',
    'spotify', 'airbnb', 'uber', 'lyft', 'booking', 'expedia', 'tripadvisor', 'walmart', 'target',
    # Các tựa game nổi tiếng (Game & Entertainment)
    'fortnite', 'minecraft', 'roblox', 'leagueoflegends', 'valorant', 'pubg', 'callofduty',
    'steampowered', 'epicgames', 'blizzard', 'riotgames', 'nintendo', 'playstation', 'xbox', 'twitch',
    

]

# ── 4. URL_SHORTENERS: Bổ sung các shortener mới ──
URL_SHORTENERS = {
    'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd', 'buff.ly',
    'adf.ly', 'tiny.cc', 'rb.gy', 'shorturl.at', 'cutt.ly', 'short.io', 'v.gd',
    'clck.ru', 'lnk.to', 'rebrandly.com', 'shorte.st', 'bc.vc', 'soo.gd', 't.ly',
    'bl.ink', 'snip.ly', 'mcaf.ee', 'x.co', 'qps.ru',
}
