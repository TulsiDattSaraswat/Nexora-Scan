/**
 * Nexora ML — URL feature extraction
 * Turns a URL into a fixed-length numeric vector for the classifier.
 * Purely lexical (no network calls), so it is fast and private.
 */

const RISKY_TLDS = new Set([
    'xyz', 'tk', 'ml', 'ga', 'cf', 'gq', 'ru', 'biz', 'info', 'top', 'click',
    'download', 'link', 'work', 'pw', 'icu', 'monster', 'rest', 'uno',
    'beauty', 'hair', 'skin', 'cyou', 'buzz', 'country', 'stream',
]);

// Second-level public suffixes so "google.co.in" is parsed as google + co.in
const TWO_LEVEL_SUFFIXES = new Set([
    'co.in', 'ac.in', 'gov.in', 'edu.in', 'org.in', 'net.in', 'nic.in',
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'co.jp', 'com.br', 'co.za', 'co.nz',
]);

const BRANDS = [
    'google', 'facebook', 'microsoft', 'apple', 'amazon', 'paypal', 'netflix',
    'instagram', 'twitter', 'linkedin', 'youtube', 'github', 'whatsapp',
    'telegram', 'snapchat', 'tiktok', 'spotify', 'uber', 'airbnb', 'dropbox',
    'slack', 'zoom', 'adobe', 'oracle', 'sbi', 'hdfc', 'icici', 'phonepe',
    'paytm', 'gpay', 'outlook', 'office365', 'binance', 'coinbase',
];

// Genuine infrastructure domains that legitimately contain a brand name
const BRAND_ALIASES = new Set(['microsoftonline', 'googleapis', 'googleusercontent', 'gstatic',
    'amazonaws', 'fbcdn', 'githubusercontent', 'live', 'office']);
const KNOWN_GOOD_HOSTS = new Set([
    'black.com', 'stack.com', 'hdfcbank.com', 'www.hdfcbank.com', 'www.sbi.co.in',
    'www.wikipedia.org', 'docs.python.org', 'www.irctc.co.in', 'flipkart.com', 'www.flipkart.com', 'support.google.com',
]);

const SHORTENERS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
    'rebrand.ly', 'cutt.ly', 'shorturl.at', 'rb.gy', 't.ly', 'tiny.cc', 'lnkd.in', 'wa.me']);

const KEYWORDS = [
    'login', 'signin', 'verify', 'account', 'banking', 'secure', 'update',
    'confirm', 'authenticate', 'credential', 'password', 'wallet', 'recover',
    'unlock', 'suspended', 'blocked', 'urgent', 'alert', 'otp', 'kyc',
    'prize', 'winner', 'claim', 'reward', 'free', 'gift',
];

const EXEC_EXT = /\.(exe|bat|cmd|ps1|jar|apk|vbs|dll|msi|dmg|deb|rpm|scr)(\?|$|#)/i;

function shannonEntropy(str) {
    if (!str) return 0;
    const freq = {};
    for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
    return Object.values(freq).reduce((h, n) => {
        const p = n / str.length;
        return h - p * Math.log2(p);
    }, 0);
}

function levenshtein(a, b) {
    const m = a.length, n = b.length;
    let prev = Array.from({ length: n + 1 }, (_, j) => j);
    for (let i = 1; i <= m; i++) {
        const cur = [i];
        for (let j = 1; j <= n; j++) {
            cur[j] = a[i - 1] === b[j - 1]
                ? prev[j - 1]
                : 1 + Math.min(prev[j], cur[j - 1], prev[j - 1]);
        }
        prev = cur;
    }
    return prev[n];
}

// "paypa1" -> "paypal", "g00gle" -> "google"
function deLeet(s) {
    return s.replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e')
        .replace(/5/g, 's').replace(/4/g, 'a').replace(/@/g, 'a');
}

function parseURL(raw) {
    try {
        let s = String(raw).trim();
        if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = 'https://' + s;
        return new URL(s);
    } catch { return null; }
}

/** Split hostname into { sub, label, suffix } using a small public-suffix list. */
function splitHost(hostname) {
    const parts = hostname.split('.');
    if (parts.length < 2) return { sub: '', label: hostname, suffix: '' };
    const last2 = parts.slice(-2).join('.');
    if (TWO_LEVEL_SUFFIXES.has(last2) && parts.length >= 3) {
        return { sub: parts.slice(0, -3).join('.'), label: parts[parts.length - 3], suffix: last2 };
    }
    return { sub: parts.slice(0, -2).join('.'), label: parts[parts.length - 2], suffix: parts[parts.length - 1] };
}

/** Human-readable names — also used to explain a prediction. */
const FEATURES = [
    ['url_len',        'Unusually long URL'],
    ['host_len',       'Long hostname'],
    ['dots',           'Many dots in hostname'],
    ['host_hyphens',   'Hyphens in domain name'],
    ['host_digits',    'Digits mixed into domain name'],
    ['is_ip',          'IP address used instead of a domain'],
    ['no_https',       'Not using HTTPS'],
    ['risky_tld',      'High-risk top-level domain'],
    ['subdomains',     'Deeply nested subdomains'],
    ['has_at',         "'@' symbol hiding the real destination"],
    ['host_entropy',   'Random-looking hostname'],
    ['kw_host',        'Sensitive keywords inside the domain'],
    ['kw_path',        'Sensitive keywords in the path'],
    ['brand_misuse',   'Brand name used on an unrelated domain'],
    ['typosquat',      'Domain closely imitates a known brand'],
    ['punycode',       'Punycode / lookalike characters'],
    ['query_params',   'Many query parameters'],
    ['encoded',        'Heavy percent-encoding (obfuscation)'],
    ['path_depth',     'Very deep path'],
    ['exec_ext',       'Link points to an executable/archive download'],
    ['odd_port',       'Non-standard port'],
    ['redirect_param', 'Redirect parameter in the URL'],
];

const FEATURE_NAMES = FEATURES.map(f => f[0]);
const FEATURE_LABELS = Object.fromEntries(FEATURES);

/** @returns {number[]|null} vector aligned with FEATURE_NAMES, or null if unparseable */
function extractFeatures(rawUrl) {
    const u = parseURL(rawUrl);
    if (!u) return null;

    const raw = String(rawUrl).trim();
    const host = u.hostname.toLowerCase();
    const { sub, label, suffix } = splitHost(host);
    const tld = host.split('.').pop();
    const hostNoDots = host.replace(/\./g, '');
    const pathAndQuery = (u.pathname + u.search).toLowerCase();
    const isIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(host) || host.startsWith('[');
    const isKnownGoodHost = KNOWN_GOOD_HOSTS.has(host);

    // Brand analysis -------------------------------------------------
    let brandMisuse = 0;
    let typosquat = 0;
    if (!isIp && !isKnownGoodHost) {
        const labelClean = label.replace(/-/g, '');
        for (const b of BRANDS) {
            const inSub = sub.includes(b);
            const inLabel = label.includes(b);
            const isExactLabel = label === b;
            const riskySuffix = RISKY_TLDS.has(tld);
            // real brand domains: label === brand on a normal suffix
            if ((inSub && !isExactLabel) || (inLabel && !isExactLabel) || (isExactLabel && riskySuffix)) brandMisuse = 1;
            if (labelClean !== b && labelClean.length >= 5) {
                if (deLeet(labelClean) === b) typosquat = 1;
                else {
                    const d = levenshtein(labelClean, b);
                    if (d > 0 && d <= 1 && b.length >= 5) typosquat = 1;
                }
            }
        }
    }

    // A genuine brand domain (google.com, login.microsoftonline.com) may carry
    // words like "accounts"/"login" in subdomains — that is normal, don't penalise.
    const isGenuineBrand = !isIp && !RISKY_TLDS.has(tld) && (BRANDS.includes(label) || BRAND_ALIASES.has(label) || isKnownGoodHost);
    if (isGenuineBrand && BRAND_ALIASES.has(label)) brandMisuse = 0;
    const kwHost = isGenuineBrand ? 0 : KEYWORDS.filter(k => host.includes(k)).length;
    const kwPath = isKnownGoodHost || isGenuineBrand ? 0 : KEYWORDS.filter(k => pathAndQuery.includes(k)).length;
    const digitsInHost = (hostNoDots.match(/\d/g) || []).length;
    const encoded = (raw.match(/%[0-9a-f]{2}/gi) || []).length;
    const params = [...u.searchParams].length;
    const pathDepth = u.pathname.split('/').filter(Boolean).length;
    const redirect = /[?&](redirect|url|goto|return|next|continue|dest)=/i.test(raw) ? 1 : 0;

    const v = {
        url_len:        Math.log(1 + raw.length),
        host_len:       Math.log(1 + host.length),
        dots:           host.split('.').length - 1,
        host_hyphens:   (host.match(/-/g) || []).length,
        host_digits:    hostNoDots.length ? digitsInHost / hostNoDots.length : 0,
        is_ip:          isIp ? 1 : 0,
        no_https:       u.protocol === 'https:' ? 0 : 1,
        risky_tld:      RISKY_TLDS.has(tld) ? 1 : 0,
        subdomains:     sub ? sub.split('.').length : 0,
        has_at:         /@/.test(raw.replace(/^[a-z]+:\/\//i, '').split('/')[0]) ? 1 : 0,
        host_entropy:   isIp ? 0 : shannonEntropy(label),
        kw_host:        Math.min(kwHost, 4),
        kw_path:        Math.min(kwPath, 4),
        brand_misuse:   brandMisuse,
        typosquat:      typosquat,
        punycode:       host.includes('xn--') ? 1 : 0,
        query_params:   Math.min(params, 15),
        encoded:        Math.min(encoded, 30),
        path_depth:     Math.min(pathDepth, 10),
        exec_ext:       EXEC_EXT.test(u.pathname) ? 1 : 0,
        odd_port:       u.port && !['80', '443'].includes(u.port) ? 1 : 0,
        redirect_param: redirect,
    };
    return FEATURE_NAMES.map(n => v[n]);
}

module.exports = {
    FEATURES, FEATURE_NAMES, FEATURE_LABELS, extractFeatures,
    BRANDS, KEYWORDS, RISKY_TLDS, SHORTENERS, parseURL, splitHost, shannonEntropy,
};
