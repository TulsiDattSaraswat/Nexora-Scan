const crypto = require('node:crypto');

const cache = new Map();
const MAX_CACHE_ITEMS = 1000;

async function lookupWebRisk(rawUrl, { apiKey = process.env.WEBRISK_API_KEY, fetchImpl = fetch, timeoutMs = 5000 } = {}) {
    if (!apiKey) return { provider: 'Google Cloud Web Risk', status: 'not_configured', matched: false };
    const key = crypto.createHash('sha256').update(rawUrl).digest('hex');
    const cached = cache.get(key);
    if (cached && cached.expiresAt > Date.now()) return { ...cached.result, cached: true };
    if (cache.size >= MAX_CACHE_ITEMS) cache.delete(cache.keys().next().value);

    const endpoint = new URL('https://webrisk.googleapis.com/v1/uris:search');
    endpoint.searchParams.set('key', apiKey);
    endpoint.searchParams.set('uri', rawUrl);
    for (const type of ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE']) endpoint.searchParams.append('threatTypes', type);
    try {
        const response = await fetchImpl(endpoint, { signal: AbortSignal.timeout(timeoutMs) });
        if (!response.ok) return { provider: 'Google Cloud Web Risk', status: 'unavailable', matched: false };
        const data = await response.json();
        const threatTypes = Array.isArray(data?.threat?.threatTypes) ? data.threat.threatTypes : [];
        const result = {
            provider: 'Google Cloud Web Risk', status: 'checked', matched: threatTypes.length > 0,
            threatTypes, expireTime: data?.threat?.expireTime || null,
        };
        const expiresAt = result.expireTime ? Date.parse(result.expireTime) : Date.now() + 5 * 60 * 1000;
        cache.set(key, { result, expiresAt: Number.isFinite(expiresAt) ? expiresAt : Date.now() + 5 * 60 * 1000 });
        return { ...result, cached: false };
    } catch {
        return { provider: 'Google Cloud Web Risk', status: 'unavailable', matched: false };
    }
}

function applyThreatIntel(result, threatIntel) {
    if (!threatIntel?.matched) return { ...result, threatIntel };
    const types = threatIntel.threatTypes.join(', ');
    const reason = `[EXTERNAL] Google Cloud Web Risk matched this URL: ${types}.`;
    return {
        ...result, verdict: 'DANGER', score: Math.max(result.score, 90), threatIntel,
        reasons: [reason, ...result.reasons],
        details: [{ label: reason, severity: 'critical', points: 90 }, ...result.details],
    };
}

function clearThreatIntelCache() { cache.clear(); }

module.exports = { lookupWebRisk, applyThreatIntel, clearThreatIntelCache };
