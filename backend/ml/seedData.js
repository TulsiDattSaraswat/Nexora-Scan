/**
 * Nexora ML — synthetic bootstrap corpus.
 *
 * IMPORTANT: this is *generated* data (seeded, reproducible), meant to give the
 * model a sensible starting point so the project works out of the box. It is
 * NOT a real-world phishing dataset. For production accuracy, retrain on real
 * labelled URLs:   node ml/train.js --csv path/to/urls.csv     (columns: url,label)
 */

function mulberry32(seed) {
    let a = seed >>> 0;
    return () => {
        a |= 0; a = (a + 0x6D2B79F5) | 0;
        let t = Math.imul(a ^ (a >>> 15), 1 | a);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

const WORDS = ['garden', 'cloud', 'media', 'travel', 'books', 'fitness', 'coffee', 'studio',
    'pixel', 'forest', 'harbor', 'market', 'science', 'design', 'kitchen', 'photo', 'music',
    'sports', 'health', 'school', 'finance', 'energy', 'robotics', 'craft', 'orbit', 'maple',
    'river', 'summit', 'nova', 'atlas', 'bakery', 'galaxy', 'lantern', 'meadow', 'pioneer',
    'quartz', 'saffron', 'tundra', 'violet', 'willow', 'zephyr', 'bright', 'cedar', 'delta',
    'ember', 'fable', 'grove', 'haven', 'ivory', 'jasper', 'karma', 'lotus', 'mosaic'];
const NEAR_BRAND_WORDS = ['black', 'stack', 'clack', 'applet', 'zoomer', 'ample', 'oracles', 'uberly'];
const BRANDS = ['google', 'facebook', 'microsoft', 'apple', 'amazon', 'paypal', 'netflix',
    'instagram', 'linkedin', 'youtube', 'github', 'whatsapp', 'spotify', 'dropbox', 'adobe',
    'sbi', 'hdfc', 'icici', 'phonepe', 'paytm', 'binance', 'coinbase'];
const KW = ['login', 'signin', 'verify', 'account', 'secure', 'update', 'confirm', 'password',
    'wallet', 'recover', 'unlock', 'suspended', 'alert', 'otp', 'kyc', 'billing', 'support'];
const GOOD_TLDS = ['com', 'com', 'com', 'org', 'net', 'io', 'co', 'edu', 'in', 'dev', 'app', 'co.in', 'co.uk'];
const BAD_TLDS = ['xyz', 'tk', 'ml', 'ga', 'cf', 'gq', 'ru', 'top', 'click', 'icu', 'biz', 'info', 'work', 'pw', 'link', 'buzz'];
const SUBS = ['www', 'blog', 'docs', 'shop', 'news', 'support', 'mail', 'app', 'help', 'store', 'learn'];
const SLUGS = ['about', 'contact', 'pricing', 'blog/2024/new-features', 'products/item', 'news/latest',
    'docs/getting-started', 'careers', 'press', 'faq', 'team', 'events/2025', 'shop/category/shoes', 'help/articles/123'];
const LEGIT_BRAND_URLS = [
    'https://accounts.google.com/signin/v2/identifier', 'https://login.microsoftonline.com/common/oauth2/authorize',
    'https://www.paypal.com/signin', 'https://appleid.apple.com/sign-in', 'https://github.com/login',
    'https://www.amazon.com/ap/signin', 'https://www.facebook.com/login/', 'https://www.netflix.com/login',
    'https://www.linkedin.com/login', 'https://drive.google.com/drive/my-drive', 'https://support.apple.com/en-in/account',
    'https://www.instagram.com/accounts/login/', 'https://zoom.us/signin', 'https://www.dropbox.com/login',
    'https://onlinesbi.sbi/retail/login.htm', 'https://netbanking.hdfcbank.com/netbanking/', 'https://www.icicibank.com/personal-banking',
    'https://github.com/owner/repo/releases/download/v1.2.0/app-setup.zip', 'https://www.adobe.com/account/sign-in.html',
    'https://pay.google.com/gp/w/home/settings', 'https://accounts.google.com/ServiceLogin?continue=https://mail.google.com',
    'https://login.live.com/login.srf', 'https://secure.paypal.com/myaccount/summary', 'https://myaccount.google.com/security',
    'https://account.microsoft.com/billing', 'https://signin.aws.amazon.com/signin', 'https://id.apple.com/account/manage', 'https://www.microsoft.com/en-us/download/details.aspx?id=12345',
];

const pick = (r, a) => a[Math.floor(r() * a.length)];
const int = (r, lo, hi) => lo + Math.floor(r() * (hi - lo + 1));
const rnd = (r, n, alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789') =>
    Array.from({ length: n }, () => alphabet[Math.floor(r() * alphabet.length)]).join('');
const maybe = (r, p) => r() < p;

function typo(r, brand) {
    const kind = int(r, 0, 4);
    const i = int(r, 1, brand.length - 2);
    switch (kind) {
        case 0: return brand.replace(/l/g, '1').replace(/o/g, '0');       // leetspeak
        case 1: return brand.slice(0, i) + brand[i] + brand.slice(i);     // doubled char
        case 2: return brand.slice(0, i) + brand.slice(i + 1);            // dropped char
        case 3: return brand.slice(0, i) + brand[i + 1] + brand[i] + brand.slice(i + 2); // swap
        default: return brand.replace('a', '4').replace('e', '3');
    }
}

function legit(r) {
    const k = r();
    const w = pick(r, WORDS), w2 = pick(r, WORDS), tld = pick(r, GOOD_TLDS);
    const scheme = maybe(r, 0.93) ? 'https' : 'http';
    if (k < 0.16) return `${scheme}://${w}.${tld}/`;
    if (k < 0.30) return `${scheme}://www.${w}${w2}.${tld}/${pick(r, SLUGS)}`;
    if (k < 0.42) return `${scheme}://${pick(r, SUBS)}.${w}.${tld}/${pick(r, SLUGS)}`;
    if (k < 0.52) { // tracking-heavy long legit URL
        const q = Array.from({ length: int(r, 4, 9) }, () => `${pick(r, ['utm_source', 'utm_medium', 'utm_campaign', 'ref', 'id', 'sid', 'lang', 'page'])}=${rnd(r, int(r, 3, 12))}`).join('&');
        return `https://www.${w}.${tld}/${pick(r, SLUGS)}?${q}`;
    }
    if (k < 0.62) return pick(r, LEGIT_BRAND_URLS);
    if (k < 0.70) return `https://${w}.${pick(r, ['edu', 'gov.in', 'ac.in', 'edu.in', 'gov.uk'])}/services/${pick(r, ['verify-application', 'login', 'account', 'update-profile', 'results'])}`;
    if (k < 0.78) return `${scheme}://my-${w}-${w2}.${tld}/${pick(r, SLUGS)}`;          // hyphens
    if (k < 0.83) return `https://${w}${int(r, 2, 99)}.${tld}/${pick(r, SLUGS)}`;       // digits
    if (k < 0.88) return `https://${w}.${pick(r, ['info', 'biz', 'xyz', 'io'])}/${pick(r, SLUGS)}`; // legit risky-ish TLD
    if (k < 0.93) return `https://${pick(r, NEAR_BRAND_WORDS)}.${tld}/${pick(r, SLUGS)}`;
    if (k < 0.97) return `https://${w}.${tld}/${pick(r, ['login', 'account/settings', 'signin', 'password-reset', 'support/ticket'])}`;
    return `https://${w}.${tld}:${pick(r, ['8443', '8080'])}/admin`;
}

function phishing(r) {
    const k = r();
    const b = pick(r, BRANDS), kw = pick(r, KW), kw2 = pick(r, KW);
    const bad = pick(r, BAD_TLDS), anyTld = maybe(r, 0.5) ? bad : pick(r, ['com', 'net', 'org', 'online', 'site']);
    const scheme = maybe(r, 0.55) ? 'http' : 'https';
    if (k < 0.16) return `${scheme}://${b}-${kw}.${anyTld}/${kw2}`;
    if (k < 0.30) return `${scheme}://${typo(r, b)}.${pick(r, ['com', 'net', bad])}/${maybe(r, 0.6) ? kw : ''}`;
    if (k < 0.42) return `${scheme}://${b}.${kw}-${kw2}.${anyTld}/index.php`;
    if (k < 0.50) return `${scheme}://${b}.com.${rnd(r, int(r, 5, 9), 'abcdefghij')}-${kw}.${bad}/`;
    if (k < 0.58) { const ip = `${int(r, 11, 223)}.${int(r, 0, 255)}.${int(r, 0, 255)}.${int(r, 1, 254)}`; return `http://${ip}/${kw}${maybe(r, 0.5) ? '.php' : ''}?id=${rnd(r, 8)}`; }
    if (k < 0.66) return `${scheme}://${rnd(r, int(r, 10, 18))}.${bad}/${kw}`;
    if (k < 0.71) return `https://${b}.com@${rnd(r, 8, 'abcdefghijklmnop')}.${bad}/${kw}`;
    if (k < 0.76) return `${scheme}://xn--${rnd(r, int(r, 6, 10), 'abcdefghijklmnop')}-${pick(r, ['9ua', '6ua', 'cwa'])}.${pick(r, ['com', bad])}/${kw}`;
    if (k < 0.82) return `http://${rnd(r, 7, 'abcdefghijklmnop')}-${pick(r, WORDS)}.${anyTld}/files/${pick(r, ['invoice', 'update', 'setup', 'document'])}.${pick(r, ['exe', 'zip', 'apk', 'scr'])}`;
    if (k < 0.87) return `https://${pick(r, WORDS)}-${kw}.${bad}/redirect?url=%68%74%74%70%3A%2F%2F${rnd(r, 6, 'abcdef')}%2E${bad}&next=${rnd(r, 12)}`;
    if (k < 0.91) return `http://${b}-${kw}.${anyTld}:${pick(r, ['8080', '8888', '2083'])}/${kw2}`;
    // compromised legit-looking site hosting a phishing kit (deep path)
    if (k < 0.94) return `https://www.${pick(r, WORDS)}${pick(r, WORDS)}.${pick(r, GOOD_TLDS)}/wp-content/${pick(r, ['uploads', 'plugins', 'includes'])}/${rnd(r, 6)}/${kw}/${pick(r, ['index.php', 'login.html', 'verify.php'])}`;
    // nested-subdomain phishing
    if (k < 0.97) return `${scheme}://${kw}.${pick(r, ['secure', 'portal', 'my'])}.${b}.${rnd(r, int(r, 5, 9), 'abcdefghijklmnop')}.${anyTld}/${kw2}`;
    // "clean-looking" phishing: https, normal TLD, brand + support wording
    return `https://${b}${pick(r, ['support', 'help', 'care', 'secure', 'service'])}-${int(r, 100, 9999)}.com/${pick(r, ['help', 'login', 'account/verify', 'ticket'])}`;
}

/**
 * @returns {{url:string,label:0|1}[]}  label 1 = phishing/malicious
 */
function generateCorpus({ perClass = 3500, seed = 1337, labelNoise = 0.02 } = {}) {
    const r = mulberry32(seed);
    const out = [];
    for (let i = 0; i < perClass; i++) {
        out.push({ url: legit(r), label: 0 });
        out.push({ url: phishing(r), label: 1 });
    }
    // light label noise keeps the model from becoming over-confident
    for (const row of out) if (r() < labelNoise) row.label = 1 - row.label;
    // deterministic shuffle
    for (let i = out.length - 1; i > 0; i--) { const j = Math.floor(r() * (i + 1)); [out[i], out[j]] = [out[j], out[i]]; }
    return out;
}

module.exports = { generateCorpus, mulberry32 };
