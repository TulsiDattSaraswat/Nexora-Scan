const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

test('URL scan sends a normalized bare domain to the backend', async () => {
    const source = fs.readFileSync(path.join(__dirname, '../../frontend/scan.js'), 'utf8');
    let sentBody;
    const sandbox = {
        window: { PIXSAFE_API_BASE: 'http://localhost:3000' },
        location: { hostname: 'localhost' },
        URL,
        AbortSignal,
        localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
        document: { getElementById: id => id === 'urlInput' ? { value: 'example.com' } : {} },
        alert: message => { throw new Error(message); },
        toggleLoading: () => {},
        runAnalysisAnimation: () => {},
        displayResult: () => {},
        saveScan: () => {},
        fetch: async (_url, options) => {
            sentBody = JSON.parse(options.body);
            assert.equal(options.credentials, 'include');
            return {
                ok: true,
                json: async () => ({ url: sentBody.url, verdict: 'SAFE', score: 1, reasons: [], timestamp: new Date().toISOString() }),
            };
        },
    };
    vm.createContext(sandbox);
    vm.runInContext(source, sandbox);
    vm.runInContext('toggleLoading = () => {}; runAnalysisAnimation = () => {}; displayResult = () => {}; saveScan = () => {};', sandbox);
    await vm.runInContext('scanURL()', sandbox);
    assert.equal(sentBody.url, 'https://example.com');
});

test('API failure renders UNKNOWN instead of a SAFE or DANGER verdict', () => {
    const source = fs.readFileSync(path.join(__dirname, '../../frontend/scan.js'), 'utf8');
    const nodes = new Map();
    const document = {
        cookie: '',
        getElementById(id) {
            if (!nodes.has(id)) nodes.set(id, { style: {}, classList: { add() {}, remove() {}, toggle() {} } });
            return nodes.get(id);
        },
    };
    const sandbox = {
        window: { PIXSAFE_API_BASE: 'http://localhost:3000' }, location: { hostname: 'localhost' },
        URL, AbortSignal, document,
        localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
        console: { error() {}, warn() {} },
        fetch: async () => { throw new Error('offline'); },
    };
    vm.createContext(sandbox);
    vm.runInContext(source, sandbox);
    vm.runInContext("handleSystemError(Object.assign(new Error('Backend offline'), { statusCode: 503 }))", sandbox);
    assert.equal(nodes.get('verdictLabel').innerText, 'UNKNOWN');
    assert.equal(nodes.get('resultCard').className, 'result-card unknown');
    assert.match(nodes.get('verdictBadge').innerText, /Unavailable/);
});

test('SUSPICIOUS results use the warning state and explain the next step', () => {
    const source = fs.readFileSync(path.join(__dirname, '../../frontend/scan.js'), 'utf8');
    const nodes = new Map();
    const document = {
        cookie: '',
        getElementById(id) {
            if (!nodes.has(id)) nodes.set(id, { style: {}, classList: { add() {}, remove() {}, toggle() {} } });
            return nodes.get(id);
        },
    };
    const sandbox = {
        window: { PIXSAFE_API_BASE: 'http://localhost:3000' }, location: { hostname: 'localhost' },
        URL, AbortSignal, document,
        localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    };
    vm.createContext(sandbox);
    vm.runInContext(source, sandbox);
    vm.runInContext("displayResult({ type: 'URL', verdict: 'SUSPICIOUS', score: 30, reasons: ['[MEDIUM] Review this URL'] })", sandbox);
    assert.equal(nodes.get('resultCard').className, 'result-card warning');
    assert.equal(nodes.get('verdictBadge').innerText, 'Review');
    assert.match(nodes.get('analysisText').innerText, /Review the reasons/);
});

test('UNKNOWN scan results are shown as unverified, not danger or safe', () => {
    const source = fs.readFileSync(path.join(__dirname, '../../frontend/scan.js'), 'utf8');
    const nodes = new Map();
    const document = { getElementById(id) { if (!nodes.has(id)) nodes.set(id, { style: {}, classList: { add() {}, remove() {}, toggle() {} } }); return nodes.get(id); } };
    const sandbox = { window: { PIXSAFE_API_BASE: 'http://localhost:3000' }, location: { hostname: 'localhost' }, URL, AbortSignal, document, localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} } };
    vm.createContext(sandbox);
    vm.runInContext(source, sandbox);
    vm.runInContext("displayResult({ type: 'IMAGE', verdict: 'UNKNOWN', score: 0, reasons: ['[INFO] Antivirus unavailable'] })", sandbox);
    assert.equal(nodes.get('verdictLabel').innerText, 'UNKNOWN');
    assert.equal(nodes.get('verdictBadge').innerText, 'Unverified');
    assert.equal(nodes.get('resultCard').className, 'result-card unknown');
    assert.match(nodes.get('analysisText').innerText, /Do not treat it as cleared/);
});

test('frontend pages reference existing local assets and implemented click handlers', () => {
    const frontendDir = path.join(__dirname, '../../frontend');
    const htmlFiles = ['index.html', 'about.html', 'scan.html', 'account.html'];
    const scripts = ['script.js', 'scan.js'].map(file => fs.readFileSync(path.join(frontendDir, file), 'utf8')).join('\n');
    const handlers = new Set([
        ...[...scripts.matchAll(/(?:function|async function)\s+([A-Za-z_$][\w$]*)\s*\(/g)].map(match => match[1]),
        ...[...scripts.matchAll(/window\.([A-Za-z_$][\w$]*)\s*=/g)].map(match => match[1]),
    ]);
    for (const file of htmlFiles) {
        const html = fs.readFileSync(path.join(frontendDir, file), 'utf8');
        for (const [, asset] of html.matchAll(/(?:src|href)="([^"#]+\.(?:js|css))"/g))
            assert.equal(fs.existsSync(path.join(frontendDir, asset)), true, `${file} references missing asset ${asset}`);
        for (const [, handler] of html.matchAll(/onclick="([A-Za-z_$][\w$]*)\s*\(/g))
            assert.equal(handlers.has(handler), true, `${file} references missing click handler ${handler}`);
    }
});

test('sign-in and registration are on a separate account page', () => {
    const frontendDir = path.join(__dirname, '../../frontend');
    const scan = fs.readFileSync(path.join(frontendDir, 'scan.html'), 'utf8');
    const account = fs.readFileSync(path.join(frontendDir, 'account.html'), 'utf8');
    assert.doesNotMatch(scan, /id="(?:authForms|loginForm|registerForm|accountDashboard)"/);
    assert.match(account, /id="loginForm"/);
    assert.match(account, /id="registerForm"/);
    assert.match(account, /id="accountDashboard"/);
    assert.match(scan, /href="account\.html"/);
});
