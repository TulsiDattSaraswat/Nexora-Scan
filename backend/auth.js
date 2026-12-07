const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('node:crypto');
const { User, databaseReady } = require('./db');

const TOKEN_TTL = '8h';
const SESSION_COOKIE = 'pixsafe_session';
const CSRF_COOKIE = 'pixsafe_csrf';

function authReady() { return Boolean(process.env.JWT_SECRET && Buffer.byteLength(process.env.JWT_SECRET) >= 32 && databaseReady()); }
function unavailable(res) { return res.status(503).json({ error: 'Accounts are unavailable until MongoDB and JWT_SECRET are configured.' }); }

function issueToken(user, secret = process.env.JWT_SECRET, options = {}) {
    return jwt.sign({ sub: String(user._id), role: user.role, ver: Number(user.tokenVersion) || 0 }, secret, { algorithm: 'HS256', expiresIn: TOKEN_TTL, issuer: 'pixsafe', audience: 'pixsafe-web', ...options });
}

function tokenVersionMatches(claims, user) { return (Number(claims?.ver) || 0) === (Number(user?.tokenVersion) || 0); }

function verifyToken(token, secret = process.env.JWT_SECRET, now = Math.floor(Date.now() / 1000)) {
    return jwt.verify(token, secret, { algorithms: ['HS256'], issuer: 'pixsafe', audience: 'pixsafe-web', clockTimestamp: now });
}

function readCookie(req, name) {
    const raw = req.headers?.cookie || req.get?.('cookie') || '';
    for (const item of raw.split(';')) {
        const [key, ...parts] = item.trim().split('=');
        if (key === name) {
            try { return decodeURIComponent(parts.join('=')); } catch { return ''; }
        }
    }
    return '';
}

function csrfCookieMatches(req) {
    const expected = readCookie(req, CSRF_COOKIE);
    const supplied = req.get?.('x-csrf-token') || req.headers?.['x-csrf-token'] || '';
    if (!expected || typeof supplied !== 'string') return false;
    const left = Buffer.from(expected);
    const right = Buffer.from(supplied);
    return left.length === right.length && crypto.timingSafeEqual(left, right);
}

function cookieOptions(req, httpOnly, path) {
    const configured = String(process.env.COOKIE_SAME_SITE || '').toLowerCase();
    const isSecure = Boolean(req.secure || process.env.NODE_ENV === 'production');
    const sameSite = ['lax', 'strict', 'none'].includes(configured) ? configured : (isSecure ? 'none' : 'lax');
    const secure = Boolean(isSecure || sameSite === 'none');
    return { httpOnly, secure, sameSite, path, maxAge: 8 * 60 * 60 * 1000 };
}

function setSessionCookies(req, res, token) {
    const csrfToken = crypto.randomBytes(32).toString('base64url');
    res.cookie(SESSION_COOKIE, token, cookieOptions(req, true, '/api'));
    res.cookie(CSRF_COOKIE, csrfToken, cookieOptions(req, false, '/'));
    return csrfToken;
}

function getOrCreateCsrfToken(req, res) {
    const token = readCookie(req, SESSION_COOKIE);
    if (!token) return '';
    try { verifyToken(token); } catch { return ''; }
    const existing = readCookie(req, CSRF_COOKIE);
    if (existing) return existing;
    const csrfToken = crypto.randomBytes(32).toString('base64url');
    res.cookie(CSRF_COOKIE, csrfToken, cookieOptions(req, false, '/'));
    return csrfToken;
}

function clearSessionCookies(req, res) {
    const sessionOptions = cookieOptions(req, true, '/api');
    const csrfOptions = cookieOptions(req, false, '/');
    delete sessionOptions.maxAge;
    delete csrfOptions.maxAge;
    res.clearCookie(SESSION_COOKIE, sessionOptions);
    res.clearCookie(CSRF_COOKIE, csrfOptions);
}

function requireAuth(req, res, next) {
    if (!authReady()) return unavailable(res);
    const match = /^Bearer\s+(.+)$/i.exec(req.get('authorization') || '');
    const cookieToken = readCookie(req, SESSION_COOKIE);
    const token = match?.[1] || cookieToken;
    if (!token) return res.status(401).json({ error: 'Sign in to continue.' });
    if (!match && !['GET', 'HEAD', 'OPTIONS'].includes(req.method) && !csrfCookieMatches(req))
        return res.status(403).json({ error: 'CSRF validation failed. Refresh the page and try again.' });
    try {
        const claims = verifyToken(token);
        User.findById(claims.sub).select('+tokenVersion').then(user => {
            if (!user) return res.status(401).json({ error: 'This account is no longer available.' });
            if (!tokenVersionMatches(claims, user)) return res.status(401).json({ error: 'Your sign-in has expired. Please sign in again.' });
            req.user = user;
            next();
        }).catch(next);
    } catch {
        return res.status(401).json({ error: 'Your sign-in has expired. Please sign in again.' });
    }
}

function optionalAuth(req, res, next) {
    const authorization = req.get('authorization');
    if (!authorization && !readCookie(req, SESSION_COOKIE)) return next();
    return requireAuth(req, res, next);
}

function requireAdmin(req, res, next) {
    if (req.user?.role !== 'admin') return res.status(403).json({ error: 'Administrator access is required.' });
    next();
}

function validPassword(password) { return typeof password === 'string' && Buffer.byteLength(password, 'utf8') >= 10 && Buffer.byteLength(password, 'utf8') <= 72; }

function mountAuthRoutes(app, dependencies = {}) {
    const UserModel = dependencies.User || User;
    const accountsAvailable = dependencies.isReady || authReady;
    app.get('/api/auth/status', (req, res) => res.json({ available: accountsAvailable() }));
    app.get('/api/auth/csrf', (req, res) => res.json({ csrfToken: getOrCreateCsrfToken(req, res) }));
    app.post('/api/auth/logout', async (req, res, next) => {
        const bearer = /^Bearer\s+(.+)$/i.exec(req.get?.('authorization') || req.headers?.authorization || '')?.[1];
        const cookieToken = readCookie(req, SESSION_COOKIE);
        const token = bearer || cookieToken;
        if (cookieToken && !bearer && !csrfCookieMatches(req)) {
            clearSessionCookies(req, res);
            return res.status(403).json({ error: 'CSRF validation failed.' });
        }
        if (token) {
            if (!accountsAvailable()) { clearSessionCookies(req, res); return unavailable(res); }
            try {
                const claims = verifyToken(token);
                await UserModel.updateOne({ _id: claims.sub }, { $inc: { tokenVersion: 1 } });
            } catch (error) {
                if (!(error instanceof jwt.JsonWebTokenError) && !(error instanceof jwt.TokenExpiredError)) return next(error);
            }
        }
        clearSessionCookies(req, res);
        return res.json({ loggedOut: true });
    });

    app.post('/api/auth/register', async (req, res, next) => {
        if (!accountsAvailable()) return unavailable(res);
        const { name, email, password } = req.body || {};
        const normalizedEmail = typeof email === 'string' ? email.trim().toLowerCase() : '';
        if (typeof name !== 'string' || name.trim().length < 1 || name.trim().length > 80 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizedEmail) || normalizedEmail.length > 254 || !validPassword(password))
            return res.status(400).json({ error: 'Enter a name, valid email, and password of 10–72 characters.' });
        try {
            await UserModel.create({ name: name.trim(), email: normalizedEmail, passwordHash: await bcrypt.hash(password, 12) });
        } catch (error) {
            if (error.code !== 11000) return next(error);
        }
        return res.status(202).json({ message: 'If this email can be registered, the account is ready. Sign in to continue.' });
    });

    app.post('/api/auth/login', async (req, res, next) => {
        if (!accountsAvailable()) return unavailable(res);
        const { email, password } = req.body || {};
        const normalizedEmail = typeof email === 'string' ? email.trim().toLowerCase() : '';
        if (!normalizedEmail || typeof password !== 'string' || password.length > 72) return res.status(400).json({ error: 'Enter your email and password.' });
        try {
            const user = await UserModel.findOne({ email: normalizedEmail }).select('+passwordHash +tokenVersion');
            if (!user || !(await bcrypt.compare(password, user.passwordHash))) return res.status(401).json({ error: 'Email or password is incorrect.' });
            const token = issueToken(user);
            const csrfToken = setSessionCookies(req, res, token);
            return res.json({ token, csrfToken, user: publicUser(user) });
        } catch (error) { return next(error); }
    });

    app.get('/api/auth/me', requireAuth, (req, res) => res.json({ user: publicUser(req.user) }));
}

function publicUser(user) { return { id: String(user._id), name: user.name, email: user.email, role: user.role, createdAt: user.createdAt }; }

module.exports = { mountAuthRoutes, requireAuth, optionalAuth, requireAdmin, authReady, issueToken, verifyToken, tokenVersionMatches, validPassword, publicUser, readCookie, csrfCookieMatches, setSessionCookies, getOrCreateCsrfToken, clearSessionCookies, SESSION_COOKIE, CSRF_COOKIE };
