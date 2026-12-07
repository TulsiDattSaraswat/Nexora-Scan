'use strict';

const { getClamAVConfig } = require('./clamav');

function validateEnvironment(env = process.env, { production = env.NODE_ENV === 'production' } = {}) {
    const errors = [];
    const port = String(env.PORT || '3000');
    if (!/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535) errors.push('PORT must be an integer from 1 to 65535.');
    const jwtSecret = env.JWT_SECRET || '';
    if (jwtSecret && Buffer.byteLength(jwtSecret) < 32) errors.push('JWT_SECRET must be at least 32 bytes.');
    if (production && !jwtSecret) errors.push('JWT_SECRET is required in production.');
    const mongo = env.MONGODB_URI || '';
    if (mongo && !/^mongodb(?:\+srv)?:\/\//i.test(mongo)) errors.push('MONGODB_URI must use mongodb:// or mongodb+srv://.');
    if (production && !mongo) errors.push('MONGODB_URI is required in production for account and report features.');
    if (production) {
        try { if (!getClamAVConfig(env)) errors.push('CLAMAV_HOST and CLAMAV_PORT must configure the antivirus scanner in production.'); }
        catch (error) { errors.push(error.message); }
    } else {
        try { getClamAVConfig(env); } catch (error) { errors.push(error.message); }
    }
    const origins = String(env.CORS_ORIGINS || '').split(',').map(value => value.trim()).filter(Boolean);
    if (production && !origins.length) errors.push('CORS_ORIGINS must list the deployed frontend origins in production.');
    if (origins.includes('*')) errors.push('CORS_ORIGINS must not contain a wildcard.');
    for (const origin of origins) {
        try {
            const parsed = new URL(origin);
            if (!['http:', 'https:'].includes(parsed.protocol) || parsed.origin !== origin) errors.push(`CORS_ORIGINS contains an invalid origin: ${origin}`);
            if (production && parsed.protocol !== 'https:') errors.push('Production CORS origins must use HTTPS.');
        } catch { errors.push(`CORS_ORIGINS contains an invalid origin: ${origin}`); }
    }
    const sameSite = String(env.COOKIE_SAME_SITE || '').toLowerCase();
    if (sameSite && !['lax', 'strict', 'none'].includes(sameSite)) errors.push('COOKIE_SAME_SITE must be Lax, Strict, or None.');
    return errors;
}

module.exports = { validateEnvironment };
