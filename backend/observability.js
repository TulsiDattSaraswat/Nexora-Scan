'use strict';

const crypto = require('node:crypto');

function requestLogging({ write = line => process.stdout.write(`${line}\n`), now = Date.now } = {}) {
    return (req, res, next) => {
        const startedAt = now();
        const requestId = crypto.randomUUID();
        req.requestId = requestId;
        res.setHeader('X-Request-ID', requestId);
        res.once('finish', () => {
            const record = {
                event: 'http_request', requestId, timestamp: new Date(now()).toISOString(),
                method: req.method, endpoint: req.path, status: res.statusCode,
                durationMs: Math.max(0, now() - startedAt),
                ...(res.locals?.verdict ? { verdict: res.locals.verdict } : {}),
                ...(res.locals?.scannerStatus ? { scannerStatus: res.locals.scannerStatus } : {}),
            };
            write(JSON.stringify(record));
        });
        next();
    };
}

module.exports = { requestLogging };
