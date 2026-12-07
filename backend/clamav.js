'use strict';

const net = require('node:net');
let versionCache = null;

function getClamAVConfig(env = process.env) {
    const host = String(env.CLAMAV_HOST || '').trim();
    if (!host) return null;
    if (/[/\\\s]/.test(host) || host.length > 253) throw new Error('CLAMAV_HOST must be a hostname or IP address, not a URL.');
    const rawPort = env.CLAMAV_PORT || '3310';
    if (!/^\d+$/.test(String(rawPort))) throw new Error('CLAMAV_PORT must be an integer from 1 to 65535.');
    const port = Number(rawPort);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('CLAMAV_PORT must be an integer from 1 to 65535.');
    return { host, port };
}

function queryClamAVVersion(options = {}) {
    if (options.versionInfo) return Promise.resolve(options.versionInfo);
    if (versionCache && versionCache.expiresAt > Date.now()) return Promise.resolve(versionCache.value);
    const host = options.host ?? process.env.CLAMAV_HOST;
    if (!host) return Promise.resolve({ engineVersion: null, signatureVersion: null });
    const port = Number(options.port ?? process.env.CLAMAV_PORT ?? 3310);
    const createConnection = options.createConnection || net.createConnection;
    return new Promise(resolve => {
        let response = '';
        let settled = false;
        const finish = value => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            socket.destroy();
            versionCache = { value, expiresAt: Date.now() + 10 * 60 * 1000 };
            resolve(value);
        };
        const socket = createConnection({ host, port });
        const timer = setTimeout(() => finish({ engineVersion: null, signatureVersion: null }), options.versionTimeoutMs ?? 2000);
        timer.unref?.();
        socket.setEncoding('utf8');
        socket.once('connect', () => socket.write(Buffer.from('zVERSION\0')));
        socket.on('data', chunk => {
            response += chunk;
            if (response.length > 1024) return finish({ engineVersion: null, signatureVersion: null });
            if (!/[\0\r\n]/.test(response)) return;
            const match = /ClamAV\s+([^/\s]+)\/([^/\s]+)\//.exec(response);
            finish({ engineVersion: match?.[1] || null, signatureVersion: match?.[2] || null });
        });
        socket.once('error', () => finish({ engineVersion: null, signatureVersion: null }));
        socket.once('close', () => { if (!settled) finish({ engineVersion: null, signatureVersion: null }); });
    });
}

function scanWithClamAV(buffer, options = {}) {
    const host = options.host ?? process.env.CLAMAV_HOST;
    if (!host) return Promise.resolve({ engine: 'ClamAV', status: 'not_configured', engineVersion: null, signatureVersion: null });
    const port = Number(options.port ?? process.env.CLAMAV_PORT ?? 3310);
    const timeoutMs = options.timeoutMs ?? 15000;
    const createConnection = options.createConnection || net.createConnection;
    if (!Buffer.isBuffer(buffer)) return Promise.resolve({ engine: 'ClamAV', status: 'unavailable', engineVersion: null, signatureVersion: null });

    return new Promise(resolve => {
        let settled = false;
        let response = '';
        const finish = result => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            socket.destroy();
            resolve(result);
        };
        const socket = createConnection({ host, port });
        const timer = setTimeout(() => finish({ status: 'unavailable', error: 'timeout' }), timeoutMs);
        timer.unref?.();
        socket.setEncoding('utf8');
        socket.once('connect', () => {
            socket.write(Buffer.from('zINSTREAM\0'));
            const chunkSize = 64 * 1024;
            for (let offset = 0; offset < buffer.length; offset += chunkSize) {
                const chunk = buffer.subarray(offset, Math.min(offset + chunkSize, buffer.length));
                const length = Buffer.alloc(4);
                length.writeUInt32BE(chunk.length);
                socket.write(length);
                socket.write(chunk);
            }
            socket.write(Buffer.alloc(4));
        });
        socket.on('data', chunk => {
            response += chunk;
            if (response.length > 4096) return finish({ status: 'unavailable', error: 'invalid_response' });
            if (!/[\0\r\n]/.test(response)) return;
            const line = response.replace(/[\0\r\n]+$/, '');
            const infected = /: (.+) FOUND$/.exec(line);
            if (infected) return finish({ status: 'infected', signature: infected[1] });
            if (/: OK$/.test(line)) return finish({ status: 'clean' });
            finish({ status: 'unavailable', error: 'invalid_response' });
        });
        socket.once('error', () => finish({ status: 'unavailable', error: 'connection_error' }));
        socket.once('close', () => { if (!settled) finish({ status: 'unavailable', error: 'connection_closed' }); });
    }).then(async result => {
        if (!['clean', 'infected'].includes(result.status)) return { engine: 'ClamAV', engineVersion: null, signatureVersion: null, ...result };
        const version = await queryClamAVVersion(options);
        return { engine: 'ClamAV', ...version, ...result };
    });
}

function applyAntivirusResult(result, antivirus) {
    const output = { ...result, reasons: [...(result.reasons || [])], details: [...(result.details || [])], antivirus };
    if (antivirus.status === 'infected') {
        output.score = 100;
        output.verdict = 'DANGER';
        const reason = 'ClamAV detected a known malware signature in this file.';
        output.reasons.unshift(`[CRITICAL] ${reason}`);
        output.details.unshift({ label: reason, severity: 'critical', points: 100 });
    } else if (antivirus.status !== 'clean' && output.verdict === 'SAFE') {
        output.verdict = 'UNKNOWN';
        const reason = 'Antivirus scanning is unavailable; this file could not be cleared.';
        output.reasons.push(`[INFO] ${reason}`);
        output.details.push({ label: reason, severity: 'info', points: 0 });
    }
    return output;
}

module.exports = { getClamAVConfig, scanWithClamAV, queryClamAVVersion, applyAntivirusResult };
