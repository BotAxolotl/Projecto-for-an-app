# ──────────────────────────────────────────────
# CẤU HÌNH
# ──────────────────────────────────────────────
BAD_TLDS = {
    'tk', 'ml', 'ga', 'cf', 'gq',          # Freenom - lạm dụng nhiều nhất
    'xyz', 'top', 'pw', 'club', 'work',
    'zip', 'mov', 'country', 'stream',
}

SUSPICIOUS_KEYWORDS = [
    'login', 'signin', 'sign-in', 'logon',
    'bank', 'banking', 'secure', 'security',
    'update', 'verify', 'verification', 'confirm',
    'account', 'password', 'credential',
    'paypal', 'ebay', 'amazon', 'apple', 'google',
    'microsoft', 'facebook', 'instagram', 'netflix',
    'support', 'helpdesk', 'suspended', 'blocked',
    'free', 'prize', 'winner', 'lucky', 'reward',
    # Thương hiệu Việt Nam
    'vietcombank', 'techcombank', 'bidv', 'agribank',
    'vpbank', 'mbbank', 'tpbank', 'sacombank',
]

MAJOR_BRANDS = [
    'paypal', 'google', 'facebook', 'amazon', 'apple',
    'microsoft', 'netflix', 'instagram', 'twitter',
    'ebay', 'dropbox', 'linkedin', 'adobe',
    'vietcombank', 'techcombank', 'bidv', 'agribank',
    'vpbank', 'mbbank', 'tpbank', 'sacombank',
]

URL_SHORTENERS = {
    'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly',
    'is.gd', 'buff.ly', 'adf.ly', 'tiny.cc', 'rb.gy',
    'shorturl.at', 'cutt.ly', 'short.io', 'v.gd', 'clck.ru',
}
