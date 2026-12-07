const test = require('node:test');
const assert = require('node:assert');
const { predictURL, fuseURLResult, modelInfo } = require('../ml/classifier');
const { extractFeatures, FEATURE_NAMES } = require('../ml/features');
const { scanURL } = require('../server');
const { train } = require('../ml/train');

test('feature vector has one entry per feature and is finite', () => {
    const f = extractFeatures('https://example.com/a?b=1');
    assert.strictEqual(f.length, FEATURE_NAMES.length);
    assert.ok(f.every(Number.isFinite));
});

test('model metadata is exposed', () => {
    const m = modelInfo();
    assert.ok(m.ready && m.holdout.f1 >= 0 && m.holdout.f1 <= 1);
    assert.ok(m.holdout.confusion && m.trainedOn);
    assert.equal(m.evaluation.strategy, 'registrable-domain-separated 80/20 holdout');
    assert.ok(m.evaluation.holdoutDomains > 0);
    assert.ok(m.holdout.rules.precision >= 0 && m.holdout.rules.recall >= 0 && m.holdout.rules.confusion);
});

test('training holds out complete registrable domains', () => {
    const rows = [
        ...Array.from({ length: 10 }, (_, i) => ({ url: `https://login-verify-${i}.xyz/account`, label: 1 })),
        ...Array.from({ length: 10 }, (_, i) => ({ url: `https://ordinary-${i}.com/about`, label: 0 })),
    ];
    const model = train({ rows, epochs: 10 });
    const training = new Set(model.trainDomains);
    assert.ok(model.holdoutDomains.length > 0);
    assert.ok(model.holdoutDomains.every(domain => !training.has(domain)));
    assert.equal(JSON.stringify(model).includes('holdoutRows'), false);
});

// Hand-written URLs that are NOT part of the training generator.
const BAD = [
    'http://paypa1-verify-account.xyz/login',
    'http://g00gle-security-alert.ml/signin',
    'https://paypal.com.account-verify.tk/update',
    'https://facebook.com@evil-site.xyz/login',
    'http://download-update.xyz/files/setup.exe',
    'https://secure-sbi-kyc-update.icu/otp',
    'https://amazon-support-4821.com/account/verify',
    'https://paypa1.com.security-check.xyz/login',
    'http://secure-amazon-billing-update.top/signin',
    'https://appleid.apple.com.verify-account.click/',
    'https://micros0ft-support-login.xyz/account',
    'https://netflix-billing-update-9372.help/verify',
];
const GOOD = [
    'https://www.wikipedia.org/wiki/Cat',
    'https://github.com/torvalds/linux',
    'https://accounts.google.com/signin',
    'https://login.microsoftonline.com/common/oauth2/authorize',
    'https://docs.python.org/3/library/json.html',
    'https://www.irctc.co.in/nget/train-search',
    'https://www.flipkart.com/search?q=shoes&otracker=search',
    'https://portal.sbi.co.in/account/overview',
    'https://www.paypal.com/signin',
    'https://support.google.com/accounts/answer/7682439',
    'https://www.amazon.com/gp/help/customer/display.html',
    'https://account.microsoft.com/account',
    'https://help.netflix.com/en/node/412',
];

for (const u of BAD) test(`flags phishing-style URL: ${u}`, () => assert.equal(scanURL(u).verdict, 'DANGER', `${u} -> ${predictURL(u).probability}`));
for (const u of GOOD) test(`full scanner does not flag legitimate URL: ${u}`, () => assert.equal(scanURL(u).verdict, 'SAFE'));

test('predictions include explainable signals for malicious URLs', () => {
    const r = predictURL('http://paypa1-verify-account.xyz/login');
    assert.ok(r.topSignals.length > 0 && r.topSignals.every(s => typeof s.label === 'string'));
});

test('fusion never downgrades a heuristic DANGER', () => {
    const h = { verdict: 'DANGER', score: 80, reasons: ['[HIGH] x'], details: [], url: 'https://www.wikipedia.org' };
    assert.strictEqual(fuseURLResult(h, { probability: 0.01, topSignals: [] }).verdict, 'DANGER');
});

test('fusion escalates a SAFE heuristic when ML is highly confident', () => {
    const h = { verdict: 'SAFE', score: 10, reasons: [], details: [], url: 'http://x.tk' };
    const r = fuseURLResult(h, { probability: 0.93, topSignals: [{ label: 'High-risk top-level domain' }] });
    assert.strictEqual(r.verdict, 'DANGER');
    assert.ok(r.reasons[0].startsWith('[ML]'));
});

test('borderline ML predictions show SUSPICIOUS instead of SAFE', () => {
    const h = { verdict: 'SAFE', score: 10, reasons: [], details: [], url: 'https://example.test' };
    const r = fuseURLResult(h, { probability: 0.58, topSignals: [{ label: 'Suspicious URL pattern' }] });
    assert.equal(r.verdict, 'SUSPICIOUS');
    assert.ok(r.score < 45);
});

test('fusion skips ML for whitelisted domains', () => {
    const h = { verdict: 'SAFE', score: 2, reasons: [], details: [], shortCircuit: 'trusted whitelist' };
    assert.strictEqual(fuseURLResult(h, { probability: 0.99, topSignals: [] }).ml.evaluated, false);
});

test('shorteners get an explicit "destination not analyzed" warning', () => {
    const h = { verdict: 'SAFE', score: 5, reasons: [], details: [], url: 'http://bit.ly/3xYzAbC' };
    const r = fuseURLResult(h, predictURL(h.url));
    assert.ok(r.reasons.some(x => /shortener/i.test(x)));
});

test('invariant: fused result is never "SAFE" with a DANGER-level score (>=45)', () => {
    for (const hScore of [0, 10, 30, 44]) {
        for (let p = 0; p <= 1.0001; p += 0.01) {
            const h = { verdict: 'SAFE', score: hScore, reasons: [], details: [], url: 'https://x.com' };
            const r = fuseURLResult(h, { probability: Math.min(p, 1), topSignals: [] });
            assert.ok(r.verdict === 'DANGER' || r.score < 45, `p=${p.toFixed(2)} h=${hScore} -> ${r.verdict}/${r.score}`);
        }
    }
});

test('displayed ML probability never claims 100% certainty', () => {
    const h = { verdict: 'SAFE', score: 0, reasons: [], details: [], url: 'http://x.tk' };
    const r = fuseURLResult(h, { probability: 0.99999, topSignals: [] });
    assert.ok(r.score <= 99);
});

test('bare domains use HTTPS defaults in the same way as explicit HTTPS URLs', () => {
    const bare = extractFeatures('example.com');
    const explicit = extractFeatures('https://example.com');
    assert.strictEqual(bare[FEATURE_NAMES.indexOf('no_https')], 0);
    assert.strictEqual(explicit[FEATURE_NAMES.indexOf('no_https')], 0);
});

test('known HDFC domain is not treated as a brand impersonation', () => {
    const f = extractFeatures('https://hdfcbank.com/personal/login');
    assert.strictEqual(f[FEATURE_NAMES.indexOf('brand_misuse')], 0);
    assert.strictEqual(f[FEATURE_NAMES.indexOf('kw_path')], 0);
});
