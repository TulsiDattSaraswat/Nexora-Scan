/**
 * Nexora Backend — server.js
 * Layered threat scanner:
 *   1. Rule/heuristic engine        (pure JS, always on)
 *   2. Local ML phishing classifier (pure JS logistic regression, always on)   -> ml/
 * Run: node server.js
 * Requires: npm install
 */

require('dotenv').config(); // loads backend/.env for local dev (Render uses real env vars)
const express = require('express');
const crypto = require('crypto');
const cors = require('cors');
const net = require('node:net');

const { predictURL, fuseURLResult, modelInfo, loadModel } = require('./ml/classifier');
const { splitHost } = require('./ml/features');
const { mountAuthRoutes, optionalAuth, authReady } = require('./auth');
const { mountFeatureRoutes, saveScan } = require('./features');
const { connectDatabase } = require('./db');
const { lookupWebRisk, applyThreatIntel } = require('./threat-intel');
const { scanWithClamAV, applyAntivirusResult, getClamAVConfig } = require('./clamav');
const { requestLogging } = require('./observability');
const { validateEnvironment } = require('./config');

const app = express();
app.use(requestLogging());
function parsePort(rawPort) {
    if (rawPort === undefined || rawPort === '') return 3000;
    if (!/^\d+$/.test(String(rawPort))) throw new Error('PORT must be an integer from 1 to 65535.');
    const port = Number(rawPort);
    if (!Number.isSafeInteger(port) || port < 1 || port > 65535) throw new Error('PORT must be an integer from 1 to 65535.');
    return port;
}
const PORT = parsePort(process.env.PORT);
const allowedOrigins = new Set((process.env.CORS_ORIGINS || 'http://localhost:5500,http://127.0.0.1:5500,http://localhost:5501,http://127.0.0.1:5501')
    .split(',').map(origin => origin.trim()).filter(Boolean));
function isOriginAllowed(origin) { return !origin || allowedOrigins.has(origin); }
const corsAllowedHeaders = ['Content-Type', 'Authorization', 'X-CSRF-Token'];

function parseTrustProxy(rawTrustProxy) {
    const setting = rawTrustProxy === undefined ? '' : String(rawTrustProxy).trim();
    if (!setting || setting.toLowerCase() === 'false' || setting === '0') return false;
    if (/^\d+$/.test(setting)) return Number(setting);
    return setting;
}
function validateClamAVEnvironment() { return getClamAVConfig(process.env); }
const trustProxySetting = parseTrustProxy(process.env.TRUST_PROXY);
app.set('trust proxy', trustProxySetting); // Set to match the number of trusted reverse proxies in deployment.
app.disable('x-powered-by');
function applySecurityHeaders(req, res, next) {
    res.set({ 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'strict-origin-when-cross-origin', 'Permissions-Policy': 'camera=(), microphone=(), geolocation=()' });
    if (req.path.startsWith('/api/')) res.set('Cache-Control', 'no-store');
    if (req.secure) res.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    next();
}
app.use(applySecurityHeaders);
app.use(cors({
    origin(origin, callback) {
        if (isOriginAllowed(origin)) return callback(null, true);
        const error = new Error('Origin not allowed by CORS');
        error.status = 403;
        return callback(error);
    },
    methods: ['GET', 'POST', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: corsAllowedHeaders,
    credentials: true,
    maxAge: 600,
}));

function rateLimit({ windowMs, max, now = Date.now }) {
    const hits = new Map();
    const cleanup = setInterval(() => {
        const cutoff = Date.now() - windowMs;
        for (const [ip, times] of hits) {
            const recent = times.filter(time => time > cutoff);
            if (recent.length) hits.set(ip, recent);
            else hits.delete(ip);
        }
    }, windowMs);
    cleanup.unref();
    return (req, res, next) => {
        const currentTime = now();
        const key = req.ip || req.socket?.remoteAddress;
        const recent = (hits.get(key) || []).filter(time => time > currentTime - windowMs);
        if (!hits.has(key) && hits.size >= 10000) hits.delete(hits.keys().next().value);
        if (recent.length >= max) {
            res.set('Retry-After', String(Math.ceil(windowMs / 1000)));
            return res.status(429).json({ error: 'Too many scans. Please wait and try again.' });
        }
        recent.push(currentTime);
        hits.set(key, recent);
        next();
    };
}

function concurrencyLimit({ max, matches }) {
    let active = 0;
    return (req, res, next) => {
        if (!matches(req)) return next();
        if (active >= max) {
            res.set('Retry-After', '1');
            return res.status(503).json({ error: 'Image scanning is busy. Wait briefly and try again.' });
        }
        active++;
        let released = false;
        const release = () => { if (!released) { released = true; active--; } };
        res.once('finish', release);
        res.once('close', release);
        next();
    };
}

const scanLimiter = rateLimit({ windowMs: 10 * 60 * 1000, max: 90 });
const imageLimiter = rateLimit({ windowMs: 10 * 60 * 1000, max: 20 });
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 15 });
const imageConcurrencyLimiter = concurrencyLimit({ max: 4, matches: req => req.method === 'POST' && req.path === '/api/scan-image' });

// Limit scan requests before parsing their bodies.
app.use((req, res, next) => {
    if (!['POST', 'PATCH', 'DELETE'].includes(req.method)) return next();
    if (['/api/auth/register', '/api/auth/login'].includes(req.path)) return authLimiter(req, res, next);
    if (req.path === '/api/scan-image') return imageLimiter(req, res, next);
    if (['/api/scan-url', '/api/scan-urls-batch'].includes(req.path)) return scanLimiter(req, res, next);
    next();
});
app.use(imageConcurrencyLimiter);
app.use(express.json({ limit: '15mb' }));

// ─────────────────────────────────────────────
//  THREAT DATABASE
// ─────────────────────────────────────────────

const WHITELIST_DOMAINS = new Set([
    'google.com', 'www.google.com', 'accounts.google.com', 'support.google.com', 'github.com', 'www.github.com',
    'microsoft.com', 'www.microsoft.com', 'apple.com', 'www.apple.com',
    'amazon.com', 'www.amazon.com', 'youtube.com', 'www.youtube.com',
    'wikipedia.org', 'www.wikipedia.org', 'linkedin.com', 'www.linkedin.com',
    'stackoverflow.com', 'twitter.com', 'x.com', 'reddit.com',
    'cloudflare.com', 'mozilla.org', 'npmjs.com', 'black.com', 'stack.com',
    'flipkart.com', 'www.flipkart.com',
    'hdfcbank.com', 'www.hdfcbank.com',
    'www.sbi.co.in',
]);

const BLACKLIST_DOMAINS = new Set([
    'malware-test.com', 'login-verify-secure.net', 'get-free-robux.biz',
    'free-gift-cards.ru', 'win-iphone-now.xyz', 'verify-account-now.tk',
    'secure-login-update.com', 'account-verify.ml', 'banking-secure.xyz',
    'paypal-verify-login.com', 'amazon-gift-claim.xyz', 'netflix-login.tk',
    'apple-id-locked.ml', 'google-security-alert.biz',
]);

// Points → keyword map
const SUSPICIOUS_KEYWORDS = {
    login: 22, verify: 22, account: 18, banking: 28, secure: 15,
    update: 15, confirm: 18, authenticate: 20, credential: 24,
    password: 24, wallet: 18, 'crypto-wallet': 20, 'reset-password': 22,
    free: 12, prize: 16, winner: 16, click: 10, urgent: 20, alert: 14,
    suspended: 22, limited: 10, exclusive: 8, otp: 20, kyc: 20,
    recover: 16, unlock: 16, blocked: 18, 'verify-now': 25,
    support: 5, help: 3, service: 3,
};

const RISKY_TLDS = new Set([
    '.xyz', '.tk', '.ml', '.ga', '.cf', '.gq', '.ru', '.biz', '.info',
    '.top', '.click', '.download', '.zip', '.link', '.work', '.pw',
    '.icu', '.monster', '.rest', '.uno', '.beauty', '.hair', '.skin',
]);

const TRUSTED_BRANDS = [
    'google', 'facebook', 'microsoft', 'apple', 'amazon', 'paypal',
    'netflix', 'instagram', 'twitter', 'linkedin', 'youtube', 'github',
    'whatsapp', 'telegram', 'snapchat', 'tiktok', 'spotify', 'uber',
    'airbnb', 'dropbox', 'slack', 'zoom', 'adobe', 'oracle', 'sbi',
    'hdfc', 'icici', 'phonepe', 'paytm', 'gpay',
];

// ─────────────────────────────────────────────
//  UTILITY — URL helpers
// ─────────────────────────────────────────────

function safeParseURL(raw) {
    try {
        if (typeof raw !== 'string' || !raw.trim() || raw.length > 4096 || /[\u0000-\u0020\u007f]/.test(raw.trim())) return null;
        raw = raw.trim();
        if (/^[a-z][a-z0-9+.-]*:/i.test(raw) && !/^https?:\/\//i.test(raw) && !/^[^/?#]+:\d+(?:[/?#]|$)/.test(raw)) return null;
        if (!/^https?:\/\//i.test(raw)) raw = 'https://' + raw;
        const parsed = new URL(raw);
        if (!['http:', 'https:'].includes(parsed.protocol) || !parsed.hostname || parsed.hostname.startsWith('.')) return null;
        if (parsed.hostname.endsWith('.')) parsed.hostname = parsed.hostname.slice(0, -1);
        return parsed;
    } catch { return null; }
}

function validateURLInput(url) {
    if (typeof url !== 'string' || !url.trim()) return { status: 400, error: 'Missing or invalid url field in request body.' };
    if (url.length > 4096) return { status: 400, error: 'URL too long (max 4096 characters).' };
    if (!safeParseURL(url.trim())) return { status: 400, error: 'Invalid URL. Enter a domain or an HTTP(S) URL.' };
    return null;
}

function validateImageInput({ fileName, fileSize, base64Image, mimeType } = {}) {
    if (typeof base64Image !== 'string' || !base64Image.length)
        return { status: 400, error: 'Valid base64 image data is required so Nexora can inspect the actual file.' };
    // Bound work on attacker-controlled input before validating or decoding it.
    const maxImageBytes = 10 * 1024 * 1024;
    const maxBase64Length = Math.ceil(maxImageBytes / 3) * 4;
    if (base64Image.length > maxBase64Length)
        return { status: 413, error: 'Image is too large (max 10 MB).' };
    const padding = base64Image.endsWith('==') ? 2 : base64Image.endsWith('=') ? 1 : 0;
    let validBase64 = base64Image.length % 4 === 0;
    for (let i = 0; validBase64 && i < base64Image.length; i++) {
        const code = base64Image.charCodeAt(i);
        const isAlphabet = (code >= 65 && code <= 90) || (code >= 97 && code <= 122)
            || (code >= 48 && code <= 57) || code === 43 || code === 47;
        if (!isAlphabet && !(code === 61 && i >= base64Image.length - padding)) validBase64 = false;
    }
    if (!validBase64 || (padding === 1 && base64Image.charAt(base64Image.length - 2) === '=')
        || (padding === 0 && base64Image.includes('=')))
        return { status: 400, error: 'Valid base64 image data is required so Nexora can inspect the actual file.' };
    const estimatedBytes = (base64Image.length / 4) * 3 - padding;
    if (estimatedBytes > maxImageBytes)
        return { status: 413, error: 'Image is too large (max 10 MB).' };
    if (fileName !== undefined && (typeof fileName !== 'string' || fileName.length > 200))
        return { status: 400, error: 'File name must be a string under 200 characters.' };
    if (fileSize !== undefined && (!Number.isSafeInteger(fileSize) || fileSize < 0))
        return { status: 400, error: 'File size must be a non-negative integer.' };
    if (mimeType && !['image/jpeg', 'image/jpg', 'image/png', 'image/gif', 'image/webp', 'image/bmp', 'image/svg+xml'].includes(String(mimeType).toLowerCase()))
        return { status: 400, error: 'Unsupported image type.' };
    const buffer = Buffer.from(base64Image, 'base64');
    if (buffer.length > maxImageBytes) return { status: 413, error: 'Image is too large (max 10 MB).' };
    if (fileSize !== undefined && buffer.length !== fileSize)
        return { status: 400, error: 'File size does not match the uploaded image data.' };
    return { buffer };
}

function validateBatchInput(urls) {
    if (!Array.isArray(urls) || urls.length === 0) return { status: 400, error: 'Provide an array of urls.' };
    if (urls.length > 20) return { status: 400, error: 'Max 20 URLs per batch request.' };
    if (urls.some(url => typeof url !== 'string' || !url.trim() || url.length > 4096 || !safeParseURL(url.trim())))
        return { status: 400, error: 'Every batch entry must be a valid domain or HTTP(S) URL under 4096 characters.' };
    return null;
}

function formatApiError(err) {
    if (err?.type === 'entity.too.large') return { status: 413, error: 'Payload too large.' };
    if (err?.type === 'entity.parse.failed') return { status: 400, error: 'Invalid JSON body.' };
    if (err?.message === 'Origin not allowed by CORS') return { status: 403, error: 'This website is not allowed to access the Nexora API.' };
    return { status: 500, error: 'Internal server error.' };
}

function containsSuspiciousKeyword(value, keyword) {
    let decoded = value;
    try { decoded = decodeURIComponent(value.replace(/\+/g, ' ')); } catch { /* keep encoded input */ }
    const normalized = ` ${decoded.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim()} `;
    const phrase = ` ${keyword.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim()} `;
    return normalized.includes(phrase);
}

function shannonEntropy(str) {
    const freq = {};
    for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
    return Object.values(freq).reduce((h, n) => {
        const p = n / str.length;
        return h - p * Math.log2(p);
    }, 0);
}

function levenshtein(a, b) {
    const m = a.length, n = b.length;
    const dp = Array.from({ length: m + 1 }, (_, i) =>
        Array.from({ length: n + 1 }, (_, j) => i === 0 ? j : j === 0 ? i : 0));
    for (let i = 1; i <= m; i++)
        for (let j = 1; j <= n; j++)
            dp[i][j] = a[i - 1] === b[j - 1]
                ? dp[i - 1][j - 1]
                : 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1]);
    return dp[m][n];
}

function detectTyposquatting(hostname) {
    const stripped = hostname.replace(/\.(com|net|org|io|co|in|biz|info|xyz|tk|ml)$/, '');
    // "paypa1" -> "paypal", "g00gle" -> "google"
    const deLeet = stripped.replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/5/g, 's').replace(/4/g, 'a');
    for (const brand of TRUSTED_BRANDS) {
        if (stripped === brand) continue;
        if (deLeet === brand) return brand;
        // Allowed edit distance scales with brand length — a 2-edit tolerance on a
        // 3-letter brand like "sbi" would flag innocent names such as "bit" or "sri".
        const maxDist = brand.length <= 4 ? 0 : brand.length <= 6 ? 1 : 2;
        const d = levenshtein(stripped, brand);
        if (d > 0 && d <= maxDist) return brand;
    }
    return null;
}

function isIPv4(host) {
    return net.isIP(host.replace(/^\[|\]$/g, '')) !== 0;
}

function countSubdomains(hostname) {
    const { sub } = splitHost(hostname);
    return sub ? sub.split('.').length : 0;
}

function rootDomain(hostname) {
    const { label, suffix } = splitHost(hostname);
    return suffix ? `${label}.${suffix}` : label;
}

// Check for brand name embedded in subdomain but not as root domain
// e.g. paypal.login-secure.xyz → paypal in subdomain, root is login-secure.xyz
function checkBrandInSubdomain(parsed) {
    const hostname = parsed.hostname.toLowerCase();
    const { sub } = splitHost(hostname);
    const root = rootDomain(hostname);
    const subLabels = sub.split('.').flatMap(label => label.split(/[-_]/)).filter(Boolean);
    for (const brand of TRUSTED_BRANDS) {
        if (subLabels.includes(brand) && !root.startsWith(brand)) return brand;
    }
    return null;
}

function hasRedirectParam(url) {
    const u = url.toLowerCase();
    return u.includes('redirect=') || u.includes('url=') || u.includes('goto=') || u.includes('return=') || u.includes('next=');
}

function hasExecutableExtension(pathname) {
    return /\.(exe|bat|cmd|ps1|jar|apk|vbs|dll|msi|dmg|deb|rpm)\b/i.test(pathname);
}

function hasArchiveOrScriptExtension(pathname) {
    return /\.(zip|sh)\b/i.test(pathname);
}

// Detect data URI abuse or JS injection fragments
function hasCodeInjectionPatterns(url) {
    const lower = url.toLowerCase();
    return lower.includes('javascript:')
        || lower.includes('data:text/html')
        || lower.includes('<script')
        || lower.includes('vbscript:')
        || lower.includes('%3cscript');
}

// ─────────────────────────────────────────────
//  URL SCORING ENGINE
// ─────────────────────────────────────────────

function analyzeURL(rawUrl) {
    if (typeof rawUrl === 'string') rawUrl = rawUrl.trim();
    const parsed = safeParseURL(rawUrl);

    if (!parsed) {
        return {
            verdict: 'DANGER',
            score: 85,
            reasons: ['[CRITICAL] URL could not be parsed — malformed or invalid.'],
            details: [{ label: 'Unparseable URL', severity: 'critical', points: 85 }],
        };
    }

    const hostname = parsed.hostname.toLowerCase();
    const fullUrl = rawUrl.toLowerCase();
    const pathname = parsed.pathname.toLowerCase();
    const tld = '.' + hostname.split('.').slice(-1)[0];
    const root = rootDomain(hostname);

    // Exact known-good hosts only, and suspicious paths still go through scoring.
    const riskyPath = Object.keys(SUSPICIOUS_KEYWORDS).some(word => `${pathname}${parsed.search}`.toLowerCase().includes(word));
    if (WHITELIST_DOMAINS.has(hostname) && (!riskyPath || ['accounts.google.com', 'support.google.com'].includes(hostname))) {
        return {
            verdict: 'SAFE',
            score: 2,
            shortCircuit: 'trusted whitelist',
            reasons: ['[SAFE] Domain is on the verified trusted whitelist.'],
            details: [{ label: 'Trusted Whitelist Domain', severity: 'safe', points: 0 }],
        };
    }

    // ── Blacklist ─────────────────────────────
    if (BLACKLIST_DOMAINS.has(hostname) || BLACKLIST_DOMAINS.has(root)) {
        return {
            verdict: 'DANGER',
            score: 99,
            shortCircuit: 'known-bad blacklist',
            reasons: ['[CRITICAL] Domain matches known phishing / malware blacklist.'],
            details: [{ label: 'Blacklisted Domain', severity: 'critical', points: 99 }],
        };
    }

    let score = 0;
    const details = [];

    const add = (label, pts, severity) => {
        score += pts;
        details.push({ label, severity, points: pts });
    };

    // Protocol
    if (parsed.protocol === 'http:') add('No HTTPS (unencrypted connection)', 15, 'high');

    // Risky TLD
    if (RISKY_TLDS.has(tld)) add(`High-risk TLD: ${tld}`, 22, 'high');

    // Subdomains
    const subCount = countSubdomains(hostname);
    if (subCount >= 4) add(`Extreme subdomain depth (${subCount})`, 24, 'high');
    else if (subCount === 3) add(`Excessive subdomain depth (${subCount})`, 14, 'medium');

    // Typosquatting root domain
    const typoTarget = detectTyposquatting(root.split('.')[0]);
    if (typoTarget) add(`Possible typosquatting — resembles "${typoTarget}"`, 26, 'high');

    // Brand in subdomain trick (e.g. paypal.fakeSite.xyz)
    const brandSub = checkBrandInSubdomain(parsed);
    if (brandSub) add(`Brand "${brandSub}" in subdomain — check the registered domain carefully`, 30, 'high');

    // Entropy
    const ent = shannonEntropy(hostname.replace(/\./g, ''));
    if (ent > 4.2) add(`Very high hostname entropy (${ent.toFixed(2)}) — looks machine-generated`, 20, 'high');
    else if (ent > 3.5) add(`Moderate hostname entropy (${ent.toFixed(2)})`, 8, 'low');

    // URL length
    if (rawUrl.length > 200) add(`Extremely long URL (${rawUrl.length} chars)`, 20, 'medium');
    else if (rawUrl.length > 100) add(`Long URL (${rawUrl.length} chars)`, Math.min(Math.floor((rawUrl.length - 100) / 20) * 5, 15), 'low');

    // Encoded chars
    const encoded = (fullUrl.match(/%[0-9a-f]{2}/gi) || []).length;
    if (encoded > 5) add(`Heavy encoding (${encoded} encoded chars) — obfuscation likely`, Math.min(encoded * 4, 20), 'high');
    else if (encoded > 2) add(`URL encoding present (${encoded} chars)`, encoded * 2, 'low');

    // IP as host
    if (isIPv4(hostname)) add('IP address as hostname — no domain registration needed', 28, 'high');

    // Punycode
    if (hostname.includes('xn--')) add('Punycode domain — possible homograph/lookalike attack', 22, 'high');

    // JS / code injection patterns
    if (hasCodeInjectionPatterns(rawUrl)) add('Code injection pattern detected in URL', 50, 'critical');

    // Suspicious keywords
    let suspiciousKeywordCount = 0;
    for (const [word, pts] of Object.entries(SUSPICIOUS_KEYWORDS)) {
        if (containsSuspiciousKeyword(fullUrl, word)) {
            suspiciousKeywordCount++;
            const sev = pts >= 20 ? 'high' : pts >= 12 ? 'medium' : 'low';
            add(`Suspicious keyword: "${word}"`, pts, sev);
        }
    }
    if (suspiciousKeywordCount >= 2) add('Multiple scam-related terms appear in the URL', 10, 'high');

    // Executable extension in path
    if (hasExecutableExtension(pathname)) add('Executable file extension in URL path', 50, 'critical');
    else if (hasArchiveOrScriptExtension(pathname)) add('Archive or script download extension in URL path', 24, 'high');

    // Open redirect
    if (hasRedirectParam(rawUrl)) add('Open redirect parameter detected', 16, 'medium');

    // Lots of query params (obfuscation)
    const paramCount = [...parsed.searchParams].length;
    if (paramCount > 6) add(`Many query parameters (${paramCount}) — possible tracking/obfuscation`, 10, 'low');

    // Numeric looking domain (e.g. 192abc.com)
    if (/^\d+[a-z]/.test(root.split('.')[0])) add('Numeric-looking domain prefix — often used in scams', 10, 'medium');

    if (details.length === 0) details.push({ label: 'No suspicious patterns detected', severity: 'safe', points: 0 });

    const finalScore = Math.min(Math.round(score), 100);
    // const verdict = finalScore >= 45 ? 'DANGER' : 'SAFE';
    const explicitCaution = details.some(detail => /Punycode domain|Open redirect parameter/.test(detail.label));
    const verdict = finalScore >= 45 ? 'DANGER' : (finalScore >= 25 || explicitCaution) ? 'SUSPICIOUS' : 'SAFE';

    const reasons = details
        .sort((a, b) => b.points - a.points)
        .map(d => `[${d.severity.toUpperCase()}] ${d.label} (+${d.points})`);

    return { verdict, score: finalScore, reasons, details };
}

// ─────────────────────────────────────────────
//  IMAGE ANALYSIS ENGINE
// ─────────────────────────────────────────────

// ── Pixel-level scanners ─────────────────────

/**
 * Detect suspicious steganography-like characteristics.
 * Looks at the LSB (least significant bit) distribution of
 * the raw base64-decoded bytes. Genuine photos have roughly
 * uniform LSB distribution; steganographic payloads skew it.
 */
function analyzeLSBEntropy(buffer) {
    // Sample up to 20 000 bytes for speed
    const sample = buffer.slice(0, 20000);
    let lsbOnes = 0;
    for (const byte of sample) lsbOnes += byte & 1;
    const ratio = lsbOnes / sample.length;
    // True uniform = 0.5 ± 0.02. Very far from 0.5 is suspicious.
    const deviation = Math.abs(ratio - 0.5);
    return { ratio, deviation };
}

/**
 * Detect hidden appended data after JPEG/PNG end-of-file markers.
 * Data after the JPEG EOI (0xFF 0xD9) or PNG IEND chunk is a
 * classic technique to hide payloads inside innocent images.
 */
function detectAppendedData(buffer) {
    // JPEG: ends with FF D9
    const jpegEOI = Buffer.from([0xFF, 0xD9]);
    const jpegIdx = buffer.indexOf(jpegEOI);
    if (jpegIdx > 0) {
        const trailing = buffer.length - (jpegIdx + 2);
        if (trailing > 0) return { found: true, bytes: trailing, type: 'JPEG' };
    }
    // PNG: ends with IEND chunk (89 50 4E 47 ... 49 45 4E 44 AE 42 60 82)
    const pngEnd = Buffer.from([0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82]);
    const pngIdx = buffer.lastIndexOf(pngEnd);
    if (pngIdx > 0) {
        const trailing = buffer.length - (pngIdx + 8);
        if (trailing > 0) return { found: true, bytes: trailing, type: 'PNG' };
    }
    return { found: false };
}

/**
 * Scan raw bytes for embedded URLs or suspicious strings.
 * Phishing kits sometimes embed URLs in image EXIF data or
 * appended bytes.
 */
function scanBytesForURLs(buffer) {
    const found = new Set();
    const chunkBytes = 256 * 1024, overlapBytes = 4096;
    const urlPattern = /https?:\/\/[^\s\x00-\x1F"'<>]{8,2048}/gi;
    for (const encoding of ['latin1', 'utf16le']) {
        for (let start = 0; start < buffer.length; start += chunkBytes - overlapBytes) {
            const alignedStart = encoding === 'utf16le' ? start - (start % 2) : start;
            const end = Math.min(buffer.length, alignedStart + chunkBytes);
            const matches = buffer.subarray(alignedStart, end).toString(encoding).match(urlPattern) || [];
            for (const match of matches) {
                found.add(match.replace(/[),.;\]}]+$/g, ''));
                if (found.size >= 20) break;
            }
            if (found.size >= 20) break;
        }
        if (found.size >= 20) break;
    }
    const namespaceHosts = new Set(['ns.adobe.com', 'www.w3.org', 'purl.org', 'iptc.org']);
    return [...found].filter(value => {
        try {
            const parsed = new URL(value);
            return ['http:', 'https:'].includes(parsed.protocol) && parsed.hostname && !namespaceHosts.has(parsed.hostname.toLowerCase());
        }
        catch { return false; }
    }).slice(0, 10);
}

/**
 * Check EXIF-like markers in JPEG for suspicious metadata.
 * Looks for APP1 (EXIF) and APP13 (IPTC) markers.
 */
function detectSuspiciousEXIF(buffer, mimeType) {
    if (mimeType !== 'image/jpeg' && mimeType !== 'image/jpg') return { found: false };
    // EXIF marker: FF E1 followed by "Exif" or "http"
    const findings = [];
    for (let i = 0; i < Math.min(buffer.length - 4, 65536); i++) {
        if (buffer[i] === 0xFF && buffer[i + 1] === 0xE1) {
            // APP1 segment
            const segLen = (buffer[i + 2] << 8) | buffer[i + 3];
            const seg = buffer.slice(i + 4, i + 4 + Math.min(segLen, 4096)).toString('latin1');
            const namespaceHosts = new Set(['ns.adobe.com', 'www.w3.org', 'purl.org', 'iptc.org']);
            const urls = seg.match(/https?:\/\/[^\s\x00-\x1F"'<>]+/gi) || [];
            const hasExternalURL = urls.some(value => {
                try { return !namespaceHosts.has(new URL(value).hostname.toLowerCase()); }
                catch { return false; }
            });
            if (hasExternalURL) findings.push('External URL found inside EXIF metadata');
        }
    }
    return { found: findings.length > 0, details: findings };
}

/**
 * Detect pixel tracker patterns: tiny 1x1 or very small images
 * used for covert tracking.
 */
function detectPixelTracker(fileSize, mimeType) {
    // GIF87a / GIF89a 1x1 pixel is 35 bytes
    // PNG 1x1 px is ~68 bytes
    // JPEG 1x1 px is ~632 bytes
    if (mimeType !== 'image/svg+xml' && fileSize < 64)
        return { likely: true, reason: `Very small image (${fileSize} bytes); size alone cannot confirm tracking` };
    return { likely: false };
}

/**
 * Compute file hash for integrity / known-bad-hash lookup.
 * In a production system you'd compare against a threat DB.
 */
function computeFileHash(buffer) {
    return crypto.createHash('sha256').update(buffer).digest('hex');
}

/**
 * Check MIME type vs actual file magic bytes (polyglot detection).
 * A JPEG claiming to be a PNG, or an EXE claiming to be a JPEG,
 * is a classic polyglot attack.
 */
function sniffImageMime(buffer) {
    if (buffer.length >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) return 'image/jpeg';
    if (buffer.length >= 8 && buffer.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]))) return 'image/png';
    if (buffer.length >= 6 && ['GIF87a', 'GIF89a'].includes(buffer.subarray(0, 6).toString('ascii'))) return 'image/gif';
    if (buffer.length >= 12 && buffer.toString('ascii', 0, 4) === 'RIFF' && buffer.toString('ascii', 8, 12) === 'WEBP') return 'image/webp';
    if (buffer.length >= 26 && buffer.toString('ascii', 0, 2) === 'BM') return 'image/bmp';
    if (/<svg(?:\s|>)/i.test(buffer.subarray(0, 4096).toString('utf8').replace(/^\uFEFF/, ''))) return 'image/svg+xml';
    return null;
}

const PNG_CRC_TABLE = Uint32Array.from({ length: 256 }, (_, value) => {
    let crc = value;
    for (let bit = 0; bit < 8; bit++) crc = (crc & 1) ? (0xedb88320 ^ (crc >>> 1)) : (crc >>> 1);
    return crc >>> 0;
});

function pngCRC32(buffer) {
    let crc = 0xffffffff;
    for (const byte of buffer) crc = PNG_CRC_TABLE[(crc ^ byte) & 0xff] ^ (crc >>> 8);
    return (crc ^ 0xffffffff) >>> 0;
}

function detectMIMEMismatch(buffer, declaredMime, fileName = '') {
    const actualMime = sniffImageMime(buffer);
    const mime = String(declaredMime || '').split(';')[0].trim().toLowerCase();
    const extension = (String(fileName).match(/\.([^.]+)$/) || [])[1]?.toLowerCase();
    const extensionTypes = { jpg: 'image/jpeg', jpeg: 'image/jpeg', jpe: 'image/jpeg', png: 'image/png', gif: 'image/gif', webp: 'image/webp', bmp: 'image/bmp', svg: 'image/svg+xml' };
    // Executable magic bytes
    const exeMagics = [
        { sig: [0x4D, 0x5A], name: 'Windows PE/EXE' },
        { sig: [0x7F, 0x45, 0x4C, 0x46], name: 'Linux ELF executable' },
        { sig: [0x50, 0x4B, 0x03, 0x04], name: 'ZIP archive (possible JAR/APK)' },
        { sig: [0xCA, 0xFE, 0xBA, 0xBE], name: 'Java class file' },
        { sig: [0x23, 0x21], name: 'Shell script (#!)' },
        { sig: [0xD0, 0xCF, 0x11, 0xE0], name: 'MS Office / OLE document' },
        { sig: [0x25, 0x50, 0x44, 0x46], name: 'PDF document' },
    ];

    for (const exe of exeMagics) {
        const matches = exe.sig.every((b, i) => buffer[i] === b);
        if (matches) return { mismatch: true, reason: `File is actually a ${exe.name} disguised as an image` };
    }
    if (!actualMime) return { mismatch: true, actualMime: null, reason: 'File signature is not a recognized image format' };

    if (mime && mime !== actualMime && !(mime === 'image/jpg' && actualMime === 'image/jpeg'))
        return { mismatch: true, actualMime, reason: `File signature is ${actualMime}, but declared MIME type is ${mime}` };
    const extensionMime = extensionTypes[extension];
    if (extensionMime && extensionMime !== actualMime)
        return { mismatch: true, actualMime, reason: `File signature is ${actualMime}, but filename extension .${extension} indicates ${extensionMime}` };
    if (extension && !extensionMime)
        return { mismatch: true, actualMime, reason: `File has an unrecognized image extension .${extension}` };
    return { mismatch: false, actualMime };
}

function validateImageStructure(buffer, mime) {
    const malformed = message => ({ valid: false, reason: message });
    if (mime === 'image/jpeg') {
        if (buffer.length < 4 || buffer[0] !== 0xff || buffer[1] !== 0xd8) return malformed('JPEG start marker is missing');
        let offset = 2, sawFrame = false, sawScan = false;
        while (offset < buffer.length) {
            if (buffer[offset] !== 0xff) {
                if (!sawScan) return malformed('JPEG data appears before a scan segment');
                offset++;
                continue;
            }
            while (buffer[offset] === 0xff) offset++;
            if (offset >= buffer.length) return malformed('JPEG marker is truncated');
            const marker = buffer[offset++];
            if (marker === 0x00) {
                if (!sawScan) return malformed('JPEG byte stuffing appears outside image data');
                continue;
            }
            if (marker === 0xd9) return sawFrame && sawScan ? { valid: true } : malformed('JPEG is missing a frame or scan segment');
            if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue;
            if (offset + 2 > buffer.length) return malformed('JPEG segment length is truncated');
            const segmentLength = buffer.readUInt16BE(offset);
            if (segmentLength < 2 || offset + segmentLength > buffer.length) return malformed('JPEG segment length exceeds file size');
            if (marker >= 0xc0 && marker <= 0xcf && ![0xc4, 0xc8, 0xcc].includes(marker)) {
                if (segmentLength < 8) return malformed('JPEG frame header is incomplete');
                const height = buffer.readUInt16BE(offset + 3);
                const width = buffer.readUInt16BE(offset + 5);
                if (!width || !height || !buffer[offset + 7]) return malformed('JPEG dimensions or component count are invalid');
                sawFrame = true;
            }
            if (marker === 0xda) {
                if (!sawFrame || segmentLength < 6) return malformed('JPEG scan header is invalid or has no frame');
                sawScan = true;
            }
            offset += segmentLength;
        }
        return malformed('JPEG is missing its end marker');
    }
    if (mime === 'image/png') {
        if (buffer.length < 20 || !buffer.subarray(0, 8).equals(Buffer.from([137,80,78,71,13,10,26,10]))) return malformed('PNG signature or chunk data is incomplete');
        let offset = 8, sawHeader = false, sawImageData = false;
        while (offset + 12 <= buffer.length) {
            const length = buffer.readUInt32BE(offset);
            if (length > buffer.length - offset - 12) return malformed('PNG chunk length exceeds file size');
            const type = buffer.toString('ascii', offset + 4, offset + 8);
            if (!sawHeader && type !== 'IHDR') return malformed('PNG does not start with an IHDR chunk');
            const expectedCRC = buffer.readUInt32BE(offset + 8 + length);
            const actualCRC = pngCRC32(buffer.subarray(offset + 4, offset + 8 + length));
            if (expectedCRC !== actualCRC) return malformed(`PNG ${type} chunk checksum is invalid`);
            if (type === 'IHDR') {
                if (sawHeader || length !== 13) return malformed('PNG IHDR chunk has an invalid length or appears more than once');
                const width = buffer.readUInt32BE(offset + 8), height = buffer.readUInt32BE(offset + 12);
                if (!width || !height || buffer[offset + 18] !== 0 || buffer[offset + 19] !== 0 || buffer[offset + 20] > 1)
                    return malformed('PNG dimensions or format methods are invalid');
                sawHeader = true;
            }
            if (type === 'IDAT') sawImageData = true;
            offset += length + 12;
            if (type === 'IEND') return length === 0 && sawImageData ? { valid: true } : malformed('PNG IEND chunk is invalid or image data is missing');
        }
        return malformed('PNG is missing a complete IEND chunk');
    }
    if (mime === 'image/gif') return buffer.length >= 14 && ['GIF87a', 'GIF89a'].includes(buffer.toString('ascii', 0, 6)) && buffer[buffer.length - 1] === 0x3b
        ? { valid: true } : malformed('GIF header or trailer is missing');
    if (mime === 'image/webp') {
        if (buffer.length < 20 || buffer.toString('ascii', 0, 4) !== 'RIFF' || buffer.toString('ascii', 8, 12) !== 'WEBP') return malformed('WebP RIFF header is invalid');
        const riffSize = buffer.readUInt32LE(4) + 8;
        if (riffSize !== buffer.length) return malformed('WebP RIFF size is inconsistent with file size');
        let offset = 12, hasImageData = false;
        while (offset + 8 <= riffSize) {
            const type = buffer.toString('ascii', offset, offset + 4);
            const length = buffer.readUInt32LE(offset + 4);
            const paddedLength = length + (length & 1);
            if (!length || paddedLength > riffSize - offset - 8) return malformed('WebP chunk length exceeds file size');
            if ((type === 'VP8 ' && length < 10) || (type === 'VP8L' && length < 5) || (type === 'VP8X' && length < 10))
                return malformed(`WebP ${type.trim()} image chunk is too short`);
            if (['VP8 ', 'VP8L', 'VP8X'].includes(type)) hasImageData = true;
            offset += 8 + paddedLength;
        }
        return hasImageData && offset === riffSize ? { valid: true } : malformed('WebP image chunk is missing or incomplete');
    }
    if (mime === 'image/bmp') {
        if (buffer.length < 26 || buffer.toString('ascii', 0, 2) !== 'BM') return malformed('BMP header is incomplete');
        const declared = buffer.readUInt32LE(2), pixelOffset = buffer.readUInt32LE(10), dibSize = buffer.readUInt32LE(14);
        const width = buffer.readInt32LE(18), height = Math.abs(buffer.readInt32LE(22));
        return declared <= buffer.length && declared >= pixelOffset && pixelOffset >= 14 + dibSize && width > 0 && height > 0
            ? { valid: true } : malformed('BMP dimensions, pixel offset, or declared size are invalid');
    }
    if (mime === 'image/svg+xml') {
        const text = buffer.toString('utf8');
        return /<svg(?:\s|>)/i.test(text) && /<\/svg\s*>\s*$/i.test(text.trim())
            ? { valid: true } : malformed('SVG root or closing tag is missing');
    }
    return malformed('Image format could not be validated');
}

// ─────────────────────────────────────────────
//  IMAGE SCAN ORCHESTRATOR
// ─────────────────────────────────────────────

function analyzeImage({ fileName, fileSize, base64Image, mimeType }) {
    let score = 0;
    const details = [];

    const add = (label, pts, severity) => {
        score += pts;
        details.push({ label, severity, points: pts });
    };

    // ── Layer 1 : Filename heuristics ──────────
    const lname = (fileName || '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
    const filenameTerms = (words) => words.some(term => {
        const phrase = term.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
        return (` ${lname} `).includes(` ${phrase} `);
    });
    let filenamePoints = 0;
    const addFilename = (label, points) => {
        const allowed = Math.min(points, 35 - filenamePoints);
        if (allowed > 0) {
            filenamePoints += allowed;
            add(label, allowed, 'medium');
        }
    };
    const DANGER_NAMES = ['virus', 'malware', 'trojan', 'hack', 'exploit', 'payload', 'keylog', 'ransomware', 'rootkit'];
    const SCAM_NAMES = ['invoice', 'bank', 'receipt', 'kyc', 'aadhaar', 'pan card', 'passport', 'otp', 'bankstatement', 'tax'];
    const WARN_NAMES = ['free', 'prize', 'winner', 'claim', 'urgent', 'alert', 'reward', 'congratulations'];

    if (filenameTerms(DANGER_NAMES)) addFilename('Filename contains a malware-related word; verify the file source', 12);
    if (filenameTerms(SCAM_NAMES)) addFilename('Filename suggests a sensitive document', 8);
    if (filenameTerms(WARN_NAMES)) addFilename('Filename contains a common scam-bait word', 5);

    // Double extension
    if (/\.(exe|bat|sh|js|php|cmd|ps1|vbs|dll)\.(png|jpg|jpeg|gif|webp)$/i.test(fileName || ''))
        add('Double extension — file masquerading as image', 55, 'critical');

    // Suspicious extension disguise
    if (/\.jpg\.zip$|\.png\.rar$|\.gif\.7z$/i.test(fileName || ''))
        add('Image extension followed by archive extension — hidden payload', 50, 'critical');

    // ── Layer 2 : Deep binary analysis ─────────
    if (base64Image) {
        const buffer = Buffer.from(base64Image, 'base64');

        // MIME mismatch
        const mimeCheck = detectMIMEMismatch(buffer, mimeType || '', fileName || '');
        if (mimeCheck.mismatch) add(mimeCheck.reason, 55, 'critical');
        if (mimeCheck.actualMime) {
            const structure = validateImageStructure(buffer, mimeCheck.actualMime);
            if (!structure.valid) add(`Malformed ${mimeCheck.actualMime} file: ${structure.reason}`, 55, 'critical');
        }

        // Appended data
        const appended = detectAppendedData(buffer);
        if (appended.found) add(`Hidden data appended after ${appended.type} EOF marker (${appended.bytes.toLocaleString()} bytes)`, 40, 'critical');

        // EXIF metadata abuse
        const exif = detectSuspiciousEXIF(buffer, mimeType);
        if (exif.found) exif.details.forEach(d => add(d, 30, 'critical'));

        // Embedded URLs in binary
        const embeddedURLs = scanBytesForURLs(buffer);
        if (embeddedURLs.length > 0) {
            add(`${embeddedURLs.length} URL(s) embedded in image binary data`, 25, 'high');
            // Also score each embedded URL and take the worst
            const urlScores = embeddedURLs.map(u => analyzeURL(u));
            const worst = urlScores.sort((a, b) => b.score - a.score)[0];
            if (worst && worst.score > 30) {
                add(`Embedded URL threat score: ${worst.score}/100 — "${worst.verdict}"`, Math.round(worst.score * 0.4), 'high');
            }
        }

        // LSB statistics are meaningful only for sufficiently large, uncompressed BMP pixel data.
        if (mimeType === 'image/bmp' && buffer.length > 2_000) {
            const lsb = analyzeLSBEntropy(buffer.slice(54));
            if (lsb.deviation > 0.12) add(`Irregular BMP pixel LSB distribution (deviation ${lsb.deviation.toFixed(3)}) — possible steganography`, 18, 'medium');
        }

        // SVG is text and can contain active content. Flag executable constructs directly.
        const textHead = buffer.toString('utf8');
        const isSvg = mimeCheck.actualMime === 'image/svg+xml';
        if (isSvg && /<script\b|\bon[a-z][\w:-]*\s*=|javascript\s*:|<foreignobject\b|<(?:iframe|object|embed)\b|data\s*:\s*text\/html|(?:href|xlink:href)\s*=\s*["']\s*(?:https?:)?\/\/|url\(\s*["']?\s*(?:https?:)?\/\//i.test(textHead))
            add('Active SVG content detected (script, event handler, embedded document, or external reference)', 55, 'critical');

        // Pixel tracker
        const tracker = detectPixelTracker(fileSize || buffer.length, mimeType);
        if (tracker.likely) add(tracker.reason, 4, 'low');

        // Very large image (> 8 MB) — steganography vessel
        if (buffer.length > 8_000_000) add(`Very large image file (${(buffer.length / 1e6).toFixed(1)} MB) — possible steganographic vessel`, 15, 'medium');

        // Compute hash
        const hash = computeFileHash(buffer);
        details.push({ label: `File SHA-256: ${hash}`, severity: 'info', points: 0 });
    }

    // ── Layer 3 : File size heuristics ─────────
    if (fileSize) {
        if (!base64Image) {
            // metadata-only mode
            if (fileSize > 4_000_000) add('Large file size; this alone does not indicate steganography', 5, 'low');
            if (fileSize < 64 && mimeType !== 'image/gif') add('Very small image; size alone cannot confirm tracking', 4, 'low');
        }
    }

    if (details.filter(d => d.severity !== 'info').length === 0)
        details.push({ label: 'No threats detected — file structure appears clean', severity: 'safe', points: 0 });

    const finalScore = Math.min(Math.round(score), 100);
    const verdict = finalScore >= 40 ? 'DANGER' : finalScore >= 20 ? 'SUSPICIOUS' : 'SAFE';

    const reasons = details
        .filter(d => d.severity !== 'info')
        .sort((a, b) => b.points - a.points)
        .map(d => `[${d.severity.toUpperCase()}] ${d.label}${d.points > 0 ? ` (+${d.points})` : ''}`);

    const infoLines = details.filter(d => d.severity === 'info').map(d => `[INFO] ${d.label}`);

    return {
        verdict,
        score: finalScore,
        reasons: [...reasons, ...infoLines],
        details,
    };
}

// ─────────────────────────────────────────────
//  ROUTES
// ─────────────────────────────────────────────

// Health check
app.get('/api/health', (req, res) => {
    let ml;
    try { ml = modelInfo(); } catch { ml = { ready: false, version: null }; }
    res.json({
        status: 'ok',
        engine: 'Nexora v3.0 — Heuristics + ML',
        ml,
        accountsAvailable: authReady(),
        threatIntelligenceAvailable: Boolean(process.env.WEBRISK_API_KEY),
        antivirus: { engine: 'ClamAV', status: getClamAVConfig() ? 'configured' : 'not_configured' },
        timestamp: new Date().toISOString(),
    });
});
app.get('/api/health/live', (req, res) => res.json({ status: 'ok', timestamp: new Date().toISOString() }));
app.get('/api/health/ready', (req, res) => {
    let modelReady = false;
    try { modelReady = Boolean(modelInfo().ready); } catch { /* missing or invalid model */ }
    const databaseConfigured = Boolean(process.env.MONGODB_URI);
    const databaseReady = require('./db').databaseReady();
    const antivirusConfigured = Boolean(getClamAVConfig());
    const ready = modelReady && (!databaseConfigured || databaseReady) && (process.env.NODE_ENV !== 'production' || antivirusConfigured);
    res.status(ready ? 200 : 503).json({
        status: ready ? 'ready' : 'not_ready', model: modelReady ? 'ready' : 'unavailable',
        database: databaseConfigured ? (databaseReady ? 'ready' : 'unavailable') : 'not_configured',
        antivirus: antivirusConfigured ? 'configured' : 'not_configured', timestamp: new Date().toISOString(),
    });
});

/** Heuristic engine + local ML, fused. Used by every URL route. */
function scanURL(url) {
    const heuristic = { ...analyzeURL(url), url };
    return fuseURLResult(heuristic, predictURL(url));
}

// URL scan
app.post('/api/scan-url', optionalAuth, async (req, res, next) => {
    const { url } = req.body || {};
    const validation = validateURLInput(url);
    if (validation) return res.status(validation.status).json({ error: validation.error });

    try {
        let result = scanURL(url.trim());
        const requestedExternalLookup = req.body?.externalLookup === true;
        const threatIntel = requestedExternalLookup ? await lookupWebRisk(url.trim()) : null;
        if (threatIntel) result = applyThreatIntel(result, threatIntel);
        res.locals.verdict = result.verdict;
        res.locals.scannerStatus = threatIntel?.status || 'local';
        const saved = await saveScan(req.user, 'URL', url.trim(), result);
        res.json({ ...result, historySaved: Boolean(saved), savedScanId: saved ? String(saved._id) : null, timestamp: new Date().toISOString() });
    } catch (error) { next(error); }
});

// Image scan
app.post('/api/scan-image', optionalAuth, async (req, res, next) => {
    const { fileName, fileSize, base64Image, mimeType } = req.body || {};
    const validation = validateImageInput({ fileName, fileSize, base64Image, mimeType });
    if (validation.error) return res.status(validation.status).json({ error: validation.error });

    try {
        const localResult = analyzeImage({ fileName, fileSize, base64Image, mimeType });
        const antivirus = await scanWithClamAV(validation.buffer);
        const result = applyAntivirusResult(localResult, antivirus);
        res.locals.verdict = result.verdict;
        res.locals.scannerStatus = antivirus.status;
        const saved = await saveScan(req.user, 'IMAGE', fileName || 'Uploaded image', result);
        res.json({ fileName, ...result, historySaved: Boolean(saved), savedScanId: saved ? String(saved._id) : null, timestamp: new Date().toISOString() });
    } catch (error) { next(error); }
});

// Batch URL scan (up to 20 at once)
app.post('/api/scan-urls-batch', optionalAuth, async (req, res, next) => {
    const { urls } = req.body || {};
    const validation = validateBatchInput(urls);
    if (validation) return res.status(validation.status).json({ error: validation.error });

    try {
        const results = [];
        for (const url of urls) {
            const result = scanURL(url.trim());
            res.locals.verdict = result.verdict;
            const saved = await saveScan(req.user, 'URL', url.trim(), result);
            results.push({ url, ...result, historySaved: Boolean(saved), savedScanId: saved ? String(saved._id) : null });
        }
        res.json({ results, count: results.length, timestamp: new Date().toISOString() });
    } catch (error) { next(error); }
});

mountAuthRoutes(app);
mountFeatureRoutes(app);

// ─────────────────────────────────────────────
//  OPTIONAL — serve a minimal HTML test page
// ─────────────────────────────────────────────

app.get('/', (req, res) => {
    res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Nexora API</title>
  <style>
    body{font-family:monospace;background:#0a0c0f;color:#e8edf5;padding:40px;max-width:800px;margin:0 auto}
    h1{color:#ff3b5c}code{background:#181c22;padding:4px 8px;border-radius:4px;color:#4da6ff}
    pre{background:#111418;border:1px solid #252b35;border-radius:8px;padding:16px;overflow:auto;font-size:13px}
    h2{color:#ffb800;margin-top:32px}
  </style>
</head>
<body>
  <h1>&#128737; Nexora Backend</h1>
  <p>Heuristic engine + local ML classifier.</p>

  <h2>Endpoints</h2>
  <pre>GET  /api/health
POST /api/scan-url          { "url": "https://example.com" }
POST /api/scan-image        { "fileName": "...", "fileSize": 1234, "base64Image": "...", "mimeType": "image/jpeg" }
POST /api/scan-urls-batch   { "urls": ["url1", "url2", ...] }
</pre>

  <h2>Quick URL test</h2>
  <pre>curl -X POST http://localhost:${PORT}/api/scan-url \\
  -H "Content-Type: application/json" \\
  -d '{"url":"http://login-verify-secure.net/account?update=1"}'</pre>
</body>
</html>`);
});

// ─────────────────────────────────────────────
//  START
// ─────────────────────────────────────────────

app.use((req, res) => res.status(404).json({ error: 'Route not found.' }));

// JSON and CORS error handler (bad JSON, payload too large, blocked origin, ...)
app.use((err, req, res, next) => {
    if (res.headersSent) return next(err);
    const result = formatApiError(err);
    if (result.status === 500) console.error(JSON.stringify({ event: 'api_error', requestId: req.requestId, timestamp: new Date().toISOString(), method: req.method, endpoint: req.path, category: err?.name || 'Error' }));
    res.status(result.status).json({ error: result.error });
});

if (require.main === module) {
    const configurationErrors = validateEnvironment();
    try { validateClamAVEnvironment(); } catch (error) { configurationErrors.push(error.message); }
    if (configurationErrors.length) {
        console.error(JSON.stringify({ event: 'configuration_error', errors: configurationErrors }));
        process.exitCode = 1;
        return;
    }
    loadModel(); // fail fast if model.json is missing, corrupt, or stale.
    if (process.env.MONGODB_URI) connectDatabase()
        .then(() => console.log('[db] MongoDB connected; accounts and saved reports are enabled.'))
        .catch(error => console.error(`[db] MongoDB connection failed (${error.name || 'Error'}).`));
    const server = app.listen(PORT, () => {
        const info = modelInfo();
        console.log(`
Nexora Backend v3.0
  Server : http://localhost:${PORT}
  Rules  : heuristic engine ............ ON
  ML     : logistic regression v${info.version} .. ON  (hold-out F1 ${info.holdout.f1}, ${info.trainedOn})

Routes:
  GET  /api/health
  POST /api/scan-url
  POST /api/scan-image
  POST /api/scan-urls-batch
  POST /api/auth/register | /api/auth/login
  GET  /api/scans | /api/analytics
  GET  /api/admin/overview (admin)
`);
    });
    server.on('error', error => {
        if (error.code === 'EADDRINUSE') console.error(`Port ${PORT} is already in use. Stop the other server or set PORT to a free port.`);
        else console.error('Nexora could not start:', error.message);
        process.exitCode = 1;
    });
}

module.exports = {
    app, analyzeURL, analyzeImage, scanURL, detectAppendedData, scanBytesForURLs, rateLimit,
    safeParseURL, validateURLInput, validateImageInput, validateBatchInput, isOriginAllowed, corsAllowedHeaders, formatApiError, parsePort, parseTrustProxy, applySecurityHeaders, concurrencyLimit,
    validateEnvironment,
    validateClamAVEnvironment,
};
