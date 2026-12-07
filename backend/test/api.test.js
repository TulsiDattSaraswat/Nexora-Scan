const test = require('node:test');
const assert = require('node:assert/strict');
const { safeParseURL, validateURLInput, validateImageInput, validateBatchInput, isOriginAllowed, corsAllowedHeaders, formatApiError, rateLimit, concurrencyLimit, parsePort, parseTrustProxy, applySecurityHeaders, validateEnvironment } = require('../server');
const { validPassword, requireAdmin, issueToken, verifyToken, tokenVersionMatches, setSessionCookies, csrfCookieMatches, readCookie, mountAuthRoutes, optionalAuth, SESSION_COOKIE, CSRF_COOKIE } = require('../auth');
const bcrypt = require('bcryptjs');
const { applyThreatIntel, lookupWebRisk } = require('../threat-intel');
const { recordJSON, scanOwnershipFilter, mountFeatureRoutes } = require('../features');
const mongoose = require('mongoose');
const { Scan } = require('../db');
const { getClamAVConfig, scanWithClamAV, queryClamAVVersion, applyAntivirusResult } = require('../clamav');
const { requestLogging } = require('../observability');
const { app } = require('../server');

test('URL validation rejects unsupported schemes, malformed input and oversized values', () => {
    for (const value of ['javascript:alert(1)', 'not a url', 'ftp://example.com', `https://${'a'.repeat(4100)}.com`])
        assert.equal(validateURLInput(value)?.status, 400);
    assert.equal(validateURLInput('example.com'), null);
    assert.equal(safeParseURL('example.com:8080')?.protocol, 'https:');
    assert.equal(safeParseURL('https://example.com.')?.hostname, 'example.com');
});

test('image validation requires actual canonical base64 and consistent metadata', () => {
    assert.equal(validateImageInput({ fileName: 'only-name.png' }).status, 400);
    assert.equal(validateImageInput({ base64Image: '' }).status, 400);
    assert.equal(validateImageInput({ base64Image: 'abc!' }).status, 400);
    assert.equal(validateImageInput({ fileSize: -1, base64Image: 'YWJj' }).status, 400);
    assert.equal(validateImageInput({ base64Image: 'YWJj', fileSize: 4 }).status, 400);
    assert.equal(validateImageInput({ base64Image: 'YWJj', fileSize: 3, mimeType: 'image/tiff' }).status, 400);
    assert.deepEqual(validateImageInput({ base64Image: 'YWJj', fileSize: 3 }), { buffer: Buffer.from('abc') });
});

test('batch URL validation enforces valid entries and batch size', () => {
    assert.equal(validateBatchInput([]).status, 400);
    assert.equal(validateBatchInput(['https://example.com', 'javascript:alert(1)']).status, 400);
    assert.equal(validateBatchInput(Array(21).fill('example.com')).status, 400);
    assert.equal(validateBatchInput(['x'.repeat(4100)]).status, 400);
    assert.equal(validateBatchInput(Array(20).fill('example.com')), null);
    assert.equal(validateBatchInput(['example.com', 'example.com']), null);
    assert.equal(validateBatchInput(['example.com', 'https://example.org']), null);
});

test('image over 10 MB is rejected before analysis', () => {
    const data = Buffer.alloc(10 * 1024 * 1024 + 1).toString('base64');
    assert.equal(validateImageInput({ base64Image: data }).status, 413);
});

test('CORS origin policy allows local configured origins and rejects unrelated websites', () => {
    assert.equal(isOriginAllowed(undefined), true);
    assert.equal(isOriginAllowed('http://localhost:5500'), true);
    assert.equal(isOriginAllowed('https://untrusted.example'), false);
    assert.deepEqual(corsAllowedHeaders, ['Content-Type', 'Authorization', 'X-CSRF-Token']);
});

test('admin middleware denies guests and normal users and accepts admins', () => {
    const statuses = [];
    const res = { status(code) { statuses.push(code); return this; }, json() { return this; } };
    let nextCalls = 0;
    requireAdmin({ user: null }, res, () => nextCalls++);
    requireAdmin({ user: { role: 'user' } }, res, () => nextCalls++);
    requireAdmin({ user: { role: 'admin' } }, res, () => nextCalls++);
    assert.deepEqual(statuses, [403, 403]);
    assert.equal(nextCalls, 1);
});

test('JWT rejects expired, tampered, and manually changed role tokens', () => {
    const secret = 'test-secret-'.repeat(4);
    const token = issueToken({ _id: 'user-1', role: 'user' }, secret);
    const valid = verifyToken(token, secret);
    assert.equal(valid.role, 'user');
    assert.throws(() => verifyToken(token, secret, Math.floor(Date.now() / 1000) + 9 * 60 * 60));
    const [header, payload, signature] = token.split('.');
    const forgedPayload = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(payload, 'base64url').toString()), role: 'admin' })).toString('base64url');
    assert.throws(() => verifyToken(`${header}.${forgedPayload}.${signature}`, secret));
    const expired = issueToken({ _id: 'user-1', role: 'user' }, secret, { expiresIn: -1 });
    assert.throws(() => verifyToken(expired, secret));
});

test('JWT session version invalidates a token after logout', () => {
    const secret = 'test-secret-'.repeat(4);
    const token = issueToken({ _id: 'user-1', role: 'user', tokenVersion: 0 }, secret);
    const claims = verifyToken(token, secret);
    assert.equal(tokenVersionMatches(claims, { tokenVersion: 0 }), true);
    assert.equal(tokenVersionMatches(claims, { tokenVersion: 1 }), false);
    assert.equal(tokenVersionMatches({ ...claims, ver: undefined }, { tokenVersion: 0 }), true);
});

test('logout checks CSRF for cookie sessions and revokes valid sessions', async () => {
    const oldSecret = process.env.JWT_SECRET;
    process.env.JWT_SECRET = 'test-secret-'.repeat(4);
    try {
        const routes = new Map();
        const mockApp = { get(path, ...handlers) { routes.set(`GET ${path}`, handlers.at(-1)); }, post(path, ...handlers) { routes.set(`POST ${path}`, handlers.at(-1)); } };
        let update;
        const mockUser = { updateOne: async (...args) => { update = args; } };
        mountAuthRoutes(mockApp, { User: mockUser, isReady: () => true });
        const token = issueToken({ _id: 'user-1', role: 'user', tokenVersion: 0 });
        const cookie = `${SESSION_COOKIE}=${token}; ${CSRF_COOKIE}=csrf-value`;
        const req = { method: 'POST', headers: { cookie, 'x-csrf-token': 'csrf-value' }, get(name) { return this.headers[name.toLowerCase()]; } };
        const res = { clearCookie() {}, status(code) { this.code = code; return this; }, json(body) { this.body = body; return this; } };
        await routes.get('POST /api/auth/logout')(req, res, error => { throw error; });
        assert.deepEqual(update, [{ _id: 'user-1' }, { $inc: { tokenVersion: 1 } }]);
        assert.deepEqual(res.body, { loggedOut: true });
        assert.equal(tokenVersionMatches(verifyToken(token), { tokenVersion: 1 }), false);

        update = null;
        const badRes = { clearCookie() {}, status(code) { this.code = code; return this; }, json(body) { this.body = body; return this; } };
        await routes.get('POST /api/auth/logout')({ ...req, headers: { cookie, 'x-csrf-token': 'wrong' } }, badRes, error => { throw error; });
        assert.equal(badRes.code, 403);
        assert.equal(update, null);
    } finally {
        if (oldSecret === undefined) delete process.env.JWT_SECRET; else process.env.JWT_SECRET = oldSecret;
    }
});

test('scan ownership queries always bind scan ID to the current user', () => {
    assert.deepEqual(scanOwnershipFilter('scan-123', 'user-456'), { _id: 'scan-123', user: 'user-456' });
});

test('rate limiter enforces configured limit and allows requests after window expires', () => {
    let time = 1000;
    const middleware = rateLimit({ windowMs: 1000, max: 2, now: () => time });
    const statuses = [];
    let nextCalls = 0;
    const invoke = () => middleware({ ip: 'client-1' }, { set() {}, status(code) { statuses.push(code); return this; }, json() { return this; } }, () => nextCalls++);
    invoke(); invoke(); invoke();
    assert.equal(nextCalls, 2);
    assert.deepEqual(statuses, [429]);
    time += 1001;
    invoke();
    assert.equal(nextCalls, 3);
});

test('TRUST_PROXY parses hop counts as numbers and disables trust for false or zero', () => {
    assert.equal(parseTrustProxy(undefined), false);
    assert.equal(parseTrustProxy(''), false);
    assert.equal(parseTrustProxy('0'), false);
    assert.equal(parseTrustProxy('false'), false);
    assert.equal(parseTrustProxy('2'), 2);
    assert.equal(parseTrustProxy('loopback'), 'loopback');
    assert.equal(parseTrustProxy(' 2 '), 2);
});

test('production environment validation rejects missing secrets, database, and exact HTTPS origins', () => {
    const errors = validateEnvironment({}, { production: true });
    assert.ok(errors.some(error => /JWT_SECRET/.test(error)));
    assert.ok(errors.some(error => /MONGODB_URI/.test(error)));
    assert.ok(errors.some(error => /CORS_ORIGINS/.test(error)));
    assert.ok(validateEnvironment({ JWT_SECRET: 's'.repeat(32), MONGODB_URI: 'mongodb://localhost/db', CORS_ORIGINS: 'http://localhost:5500', CLAMAV_HOST: 'clamav' }, { production: true }).some(error => /must use HTTPS/.test(error)));
    assert.deepEqual(validateEnvironment({ NODE_ENV: 'production', JWT_SECRET: 's'.repeat(32), MONGODB_URI: 'mongodb+srv://db.example/app', CORS_ORIGINS: 'https://nexora.example', COOKIE_SAME_SITE: 'none', PORT: '3000', CLAMAV_HOST: 'clamav.internal', CLAMAV_PORT: '3310' }), []);
});

test('ClamAV config rejects URL-style hosts and invalid ports', () => {
    assert.equal(getClamAVConfig({}), null);
    assert.throws(() => getClamAVConfig({ CLAMAV_HOST: 'http://localhost' }), /hostname or IP address/);
    assert.throws(() => getClamAVConfig({ CLAMAV_HOST: 'clamav', CLAMAV_PORT: '70000' }), /CLAMAV_PORT/);
});

test('ClamAV unavailable or infected results never become SAFE', () => {
    const safe = { verdict: 'SAFE', score: 0, reasons: [], details: [] };
    assert.equal(applyAntivirusResult(safe, { engine: 'ClamAV', status: 'unavailable' }).verdict, 'UNKNOWN');
    const infected = applyAntivirusResult(safe, { engine: 'ClamAV', status: 'infected', signature: 'Test.Malware' });
    assert.equal(infected.verdict, 'DANGER');
    assert.equal(infected.score, 100);
    assert.ok(infected.reasons[0].includes('ClamAV'));
    assert.equal(applyAntivirusResult({ ...safe, verdict: 'SUSPICIOUS' }, { engine: 'ClamAV', status: 'unavailable' }).verdict, 'SUSPICIOUS');
});

test('ClamAV INSTREAM request sends bytes and reports a detected signature', async () => {
    const { EventEmitter } = require('node:events');
    let protocol = Buffer.alloc(0);
    let payload = Buffer.alloc(0);
    const createConnection = () => {
        const socket = new EventEmitter();
        socket.setEncoding = () => {};
        socket.destroy = () => {};
        socket.write = chunk => {
            if (typeof chunk === 'string') protocol = Buffer.concat([protocol, Buffer.from(chunk)]);
            else {
                if (!protocol.length && chunk.toString('utf8').startsWith('zINSTREAM\0')) protocol = Buffer.from(chunk);
                else payload = Buffer.concat([payload, chunk]);
                if (chunk.length === 4 && chunk.readUInt32BE(0) === 0) queueMicrotask(() => socket.emit('data', 'stream: Test.Malware FOUND\0'));
            }
        };
        queueMicrotask(() => socket.emit('connect'));
        return socket;
    };
    const result = await scanWithClamAV(Buffer.from('sample'), { host: 'clamav.internal', port: 3310, createConnection, timeoutMs: 500, versionInfo: { engineVersion: 'test', signatureVersion: '123' } });
    assert.equal(protocol.toString(), 'zINSTREAM\0');
    assert.equal(result.status, 'infected');
    assert.equal(result.signature, 'Test.Malware');
    assert.ok(payload.includes(Buffer.from('sample')));
});

test('ClamAV VERSION response exposes engine and signature database versions', async () => {
    const { EventEmitter } = require('node:events');
    const createConnection = () => {
        const socket = new EventEmitter();
        socket.setEncoding = () => {};
        socket.destroy = () => {};
        socket.write = command => {
            assert.equal(Buffer.from(command).toString(), 'zVERSION\0');
            queueMicrotask(() => socket.emit('data', 'ClamAV 1.2.3/456/Mon Dec 01 00:00:00 2026\0'));
        };
        queueMicrotask(() => socket.emit('connect'));
        return socket;
    };
    const version = await queryClamAVVersion({ host: 'clamav.internal', port: 3310, createConnection, versionTimeoutMs: 500 });
    assert.deepEqual(version, { engineVersion: '1.2.3', signatureVersion: '456' });
});

test('UNKNOWN is a compatible saved scan verdict', () => {
    const record = new Scan({ user: new mongoose.Types.ObjectId(), scanType: 'IMAGE', target: 'photo.png', verdict: 'UNKNOWN', score: 0 });
    assert.equal(record.validateSync(), undefined);
});

test('request logs include request ID and timing without query strings or body contents', () => {
    let log;
    let nextCalls = 0;
    const req = { method: 'POST', path: '/api/scan-url', originalUrl: '/api/scan-url?secret=hidden', body: { url: 'https://private.example' } };
    const listeners = {};
    const res = { locals: {}, setHeader(name, value) { this[name] = value; }, once(name, fn) { listeners[name] = fn; }, statusCode: 200 };
    let time = 1000;
    requestLogging({ write: line => { log = JSON.parse(line); }, now: () => time })(req, res, () => nextCalls++);
    time = 1125;
    listeners.finish();
    assert.equal(nextCalls, 1);
    assert.equal(log.requestId, res['X-Request-ID']);
    assert.equal(log.durationMs, 125);
    assert.equal(log.endpoint, '/api/scan-url');
    assert.equal(JSON.stringify(log).includes('private.example'), false);
    assert.equal(JSON.stringify(log).includes('hidden'), false);
});

test('HTTP liveness and readiness endpoints return request IDs and model status', async t => {
    const server = app.listen(0, '127.0.0.1');
    t.after(() => new Promise(resolve => server.close(resolve)));
    await new Promise((resolve, reject) => { server.once('listening', resolve); server.once('error', reject); });
    const base = `http://127.0.0.1:${server.address().port}`;
    const live = await fetch(`${base}/api/health/live`);
    const ready = await fetch(`${base}/api/health/ready`);
    assert.equal(live.status, 200);
    assert.match(live.headers.get('x-request-id'), /^[0-9a-f-]{36}$/);
    assert.equal((await live.json()).status, 'ok');
    assert.equal(ready.status, 200);
    assert.equal((await ready.json()).model, 'ready');
});

test('HTTP image scan reports UNKNOWN when local checks pass but ClamAV is not configured', async t => {
    const oldHost = process.env.CLAMAV_HOST;
    const oldPort = process.env.CLAMAV_PORT;
    delete process.env.CLAMAV_HOST;
    delete process.env.CLAMAV_PORT;
    t.after(() => {
        if (oldHost === undefined) delete process.env.CLAMAV_HOST; else process.env.CLAMAV_HOST = oldHost;
        if (oldPort === undefined) delete process.env.CLAMAV_PORT; else process.env.CLAMAV_PORT = oldPort;
    });
    const server = app.listen(0, '127.0.0.1');
    t.after(() => new Promise(resolve => server.close(resolve)));
    await new Promise((resolve, reject) => { server.once('listening', resolve); server.once('error', reject); });
    const image = Buffer.from('GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff\x21\xf9\x04\x01\x00\x00\x00\x00\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;', 'binary');
    const response = await fetch(`http://127.0.0.1:${server.address().port}/api/scan-image`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ fileName: 'photo.gif', fileSize: image.length, mimeType: 'image/gif', base64Image: image.toString('base64') }),
    });
    const result = await response.json();
    assert.equal(response.status, 200);
    assert.equal(result.verdict, 'UNKNOWN');
    assert.equal(result.antivirus.status, 'not_configured');
});

test('PORT only accepts valid numeric TCP ports', () => {
    assert.equal(parsePort(undefined), 3000);
    assert.equal(parsePort('5500'), 5500);
    for (const value of ['0', '65536', 'abc', '3000/api']) assert.throws(() => parsePort(value));
});

test('session cookies are HttpOnly, secure on HTTPS, and protected by a double-submit CSRF token', () => {
    const cookies = new Map();
    const res = { cookie(name, value, options) { cookies.set(name, { value, options }); } };
    const csrf = setSessionCookies({ secure: true }, res, 'signed-jwt');
    assert.equal(cookies.get(SESSION_COOKIE).value, 'signed-jwt');
    assert.equal(cookies.get(SESSION_COOKIE).options.httpOnly, true);
    assert.equal(cookies.get(SESSION_COOKIE).options.secure, true);
    assert.equal(cookies.get(SESSION_COOKIE).options.path, '/api');
    assert.equal(cookies.get(CSRF_COOKIE).options.httpOnly, false);
    assert.equal(readCookie({ headers: { cookie: `other=x; ${CSRF_COOKIE}=${csrf}` } }, CSRF_COOKIE), csrf);
    assert.equal(csrfCookieMatches({ method: 'POST', headers: { cookie: `${CSRF_COOKIE}=${csrf}`, 'x-csrf-token': csrf } }), true);
    assert.equal(csrfCookieMatches({ method: 'POST', headers: { cookie: `${CSRF_COOKIE}=${csrf}`, 'x-csrf-token': 'wrong' } }), false);
});

test('optional authentication recognizes cookie sessions but leaves guests anonymous', () => {
    let guestNext = 0;
    optionalAuth({ headers: {}, get: () => undefined }, {}, () => guestNext++);
    assert.equal(guestNext, 1);
    let statusCode;
    const res = { status(code) { statusCode = code; return this; }, json() { return this; } };
    optionalAuth({ method: 'POST', headers: { cookie: `${SESSION_COOKIE}=invalid` }, get: name => name === 'cookie' ? `${SESSION_COOKIE}=invalid` : undefined }, res, () => assert.fail('cookie session must be authenticated'));
    assert.equal(statusCode, 503); // accounts are deliberately unavailable in this isolated test process
});

test('API responses receive security and no-cache headers', () => {
    const headers = {};
    let nextCalls = 0;
    applySecurityHeaders({ path: '/api/health', secure: true }, { set(name, value) { if (typeof name === 'object') Object.assign(headers, name); else headers[name] = value; } }, () => nextCalls++);
    assert.equal(headers['X-Content-Type-Options'], 'nosniff');
    assert.equal(headers['X-Frame-Options'], 'DENY');
    assert.equal(headers['Cache-Control'], 'no-store');
    assert.match(headers['Strict-Transport-Security'], /max-age=31536000/);
    assert.equal(nextCalls, 1);
});

test('rate limiter handles a burst of 100 requests without exceeding its limit', async () => {
    const middleware = rateLimit({ windowMs: 60_000, max: 90 });
    let allowed = 0;
    let rejected = 0;
    const makeRequest = () => new Promise(resolve => setImmediate(() => middleware(
        { ip: 'burst-client', socket: { remoteAddress: 'ignored-fallback' } },
        { set() {}, status(code) { assert.equal(code, 429); return this; }, json() { rejected++; resolve(); } },
        () => { allowed++; resolve(); },
    )));
    await Promise.all(Array.from({ length: 100 }, makeRequest));
    assert.equal(allowed, 90);
    assert.equal(rejected, 10);
});

test('image body concurrency cap rejects excess requests and releases slots on completion', async () => {
    const middleware = concurrencyLimit({ max: 4, matches: req => req.path === '/api/scan-image' });
    let allowed = 0, rejected = 0;
    const completions = [];
    const invoke = () => new Promise(resolve => setImmediate(() => middleware(
        { path: '/api/scan-image' },
        { once(event, callback) { if (event === 'finish') completions.push(callback); }, set() {}, status(code) { assert.equal(code, 503); return this; }, json() { rejected++; resolve(); } },
        () => { allowed++; resolve(); },
    )));
    await Promise.all(Array.from({ length: 100 }, invoke));
    assert.equal(allowed, 4);
    assert.equal(rejected, 96);
    completions.forEach(finish => finish());
    await invoke();
    assert.equal(allowed, 5);
});

test('cross-user scan deletion and PDF lookup return not found', async () => {
    const routes = new Map();
    const mockApp = { get(path, ...handlers) { routes.set(`GET ${path}`, handlers.at(-1)); }, delete(path, ...handlers) { routes.set(`DELETE ${path}`, handlers.at(-1)); }, patch(path, ...handlers) { routes.set(`PATCH ${path}`, handlers.at(-1)); } };
    const queries = [];
    const mockScan = {
        findOneAndDelete: async query => { queries.push(query); return null; },
        findOne: query => ({ lean: async () => { queries.push(query); return null; } }),
    };
    mountFeatureRoutes(mockApp, { Scan: mockScan, User: {} });
    const id = new mongoose.Types.ObjectId().toString();
    const req = { params: { id }, user: { _id: 'user-a' } };
    const responses = [];
    const res = { status(code) { this.code = code; return this; }, json(body) { responses.push({ code: this.code, body }); }, setHeader() {} };
    await routes.get('DELETE /api/scans/:id')(req, res, error => { throw error; });
    await routes.get('GET /api/scans/:id/report.pdf')(req, res, error => { throw error; });
    assert.deepEqual(queries, [{ _id: id, user: 'user-a' }, { _id: id, user: 'user-a' }]);
    assert.deepEqual(responses.map(response => response.code), [404, 404]);
});

test('API error formatter returns stable client-safe status and messages', () => {
    assert.deepEqual(formatApiError({ type: 'entity.parse.failed' }), { status: 400, error: 'Invalid JSON body.' });
    assert.deepEqual(formatApiError({ type: 'entity.too.large' }), { status: 413, error: 'Payload too large.' });
    assert.equal(formatApiError(new Error('Origin not allowed by CORS')).status, 403);
    assert.equal(formatApiError(new Error('secret internal detail')).error, 'Internal server error.');
});

test('password policy uses UTF-8 byte length for bcrypt limits', () => {
    assert.equal(validPassword('short'), false);
    assert.equal(validPassword('correct-horse-battery'), true);
    assert.equal(validPassword('😀'.repeat(19)), false);
});

test('registration returns the same response for new and already-used email addresses', async () => {
    const routes = new Map();
    const mockApp = { get(path, ...handlers) { routes.set(`GET ${path}`, handlers.at(-1)); }, post(path, ...handlers) { routes.set(`POST ${path}`, handlers.at(-1)); } };
    let createdAccount;
    const mockUser = { create: async user => { if (user.email === 'used@example.com') { const error = new Error('duplicate'); error.code = 11000; throw error; } createdAccount = user; return user; } };
    mountAuthRoutes(mockApp, { User: mockUser, isReady: () => true });
    const outcomes = [];
    for (const email of ['new@example.com', 'used@example.com']) {
        const req = { body: { name: 'Nexora User', email, password: 'safe-password-123' } };
        const res = { status(code) { this.code = code; return this; }, json(body) { outcomes.push({ code: this.code, body }); } };
        await routes.get('POST /api/auth/register')(req, res, error => { throw error; });
    }
    assert.deepEqual(outcomes[0], outcomes[1]);
    assert.equal(outcomes[0].code, 202);
    assert.match(outcomes[0].body.message, /Sign in to continue/);
    assert.notEqual(createdAccount.passwordHash, 'safe-password-123');
    assert.equal(await bcrypt.compare('safe-password-123', createdAccount.passwordHash), true);
});

test('Web Risk match elevates a result and safe or unavailable response stays informative', () => {
    const original = { verdict: 'SAFE', score: 10, reasons: [], details: [] };
    const matched = applyThreatIntel(original, { status: 'checked', matched: true, threatTypes: ['SOCIAL_ENGINEERING'] });
    assert.equal(matched.verdict, 'DANGER');
    assert.equal(matched.score, 90);
    const unmatched = applyThreatIntel(original, { status: 'checked', matched: false, threatTypes: [] });
    assert.equal(unmatched.verdict, 'SAFE');
    assert.equal(unmatched.threatIntel.status, 'checked');
    const unavailable = applyThreatIntel({ verdict: 'SUSPICIOUS', score: 30, reasons: ['local signal'], details: [] }, { status: 'unavailable', matched: false });
    assert.equal(unavailable.verdict, 'SUSPICIOUS');
    assert.equal(unavailable.score, 30);
});

test('slow threat-intelligence lookups time out as unavailable without changing local verdicts', async () => {
    const keepAlive = setTimeout(() => {}, 100);
    let result;
    try {
        result = await lookupWebRisk('https://example.test', {
            apiKey: 'test-key', timeoutMs: 5,
            fetchImpl: (_url, { signal }) => new Promise((_resolve, reject) => signal.addEventListener('abort', () => reject(signal.reason), { once: true })),
        });
    } finally { clearTimeout(keepAlive); }
    assert.equal(result.status, 'unavailable');
    assert.equal(result.matched, false);
});

test('saved scan API records omit private password data', () => {
    const user = { name: 'Sam', email: 'sam@example.com', passwordHash: 'never expose this' };
    const output = JSON.stringify(recordJSON({ _id: 'abc', user, scanType: 'URL', target: 'example.com', verdict: 'SAFE', score: 0, reasons: [], details: [], createdAt: new Date() }));
    assert.equal(output.includes('never expose this'), false);
});
