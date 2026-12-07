#!/usr/bin/env node
/**
 * Nexora ML — trainer.
 * Trains an L2-regularised logistic regression (full-batch gradient descent)
 * on URL features and writes ml/model.json.
 *
 *   node ml/train.js                       # train on the built-in synthetic corpus
 *   node ml/train.js --csv urls.csv        # train on labelled data (header: url,label ; label 1=malicious)
 */
const fs = require('fs');
const path = require('path');
const { extractFeatures, FEATURE_NAMES, splitHost } = require('./features');
const { generateCorpus, mulberry32 } = require('./seedData');
const { parseCSVLine } = require('./csv');

const MODEL_PATH = path.join(__dirname, 'model.json');
const sigmoid = z => 1 / (1 + Math.exp(-Math.max(-30, Math.min(30, z))));

function loadCSV(file) {
    const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/).filter(Boolean);
    const header = parseCSVLine(lines[0]).map(value => value.trim().toLowerCase());
    const ui = header.indexOf('url'), li = header.indexOf('label');
    if (ui < 0 || li < 0) throw new Error('CSV needs a header with "url" and "label" columns');
    return lines.slice(1).map(l => {
        const cols = parseCSVLine(l);
        const lab = (cols[li] || '').trim().toLowerCase();
        if (!['1', '0', 'bad', 'good', 'phishing', 'benign', 'malicious', 'malware', 'defacement'].includes(lab))
            throw new Error(`Unrecognized label "${lab}" in CSV`);
        return { url: (cols[ui] || '').trim(), label: ['1', 'bad', 'phishing', 'malicious', 'malware', 'defacement'].includes(lab) ? 1 : 0 };
    }).filter(row => row.url);
}

function metrics(y, p) {
    let tp = 0, fp = 0, tn = 0, fn = 0;
    y.forEach((t, i) => { const pred = p[i] >= 0.5 ? 1 : 0; if (t && pred) tp++; else if (!t && pred) fp++; else if (!t && !pred) tn++; else fn++; });
    const precision = tp / Math.max(1, tp + fp), recall = tp / Math.max(1, tp + fn);
    return {
        accuracy: +((tp + tn) / y.length).toFixed(4),
        precision: +precision.toFixed(4),
        recall: +recall.toFixed(4),
        f1: +(2 * precision * recall / Math.max(1e-9, precision + recall)).toFixed(4),
        confusion: { tp, fp, tn, fn },
    };
}

function train({ rows, epochs = 900, lr = 0.3, l2 = 1e-3, seed = 7, source = 'synthetic' } = {}) {
    let data = [];
    for (const r of rows) { const f = extractFeatures(r.url); if (f) data.push({ f, y: r.label, url: r.url }); }
    const positives = data.filter(row => row.y === 1).length;
    const negatives = data.length - positives;
    if (positives < 2 || negatives < 2) throw new Error('Training requires at least two positive and two negative labeled URLs.');

    // Bound training cost and balance the classes with deterministic sampling.
    const rand = mulberry32(seed);
    const maxPerClass = 10000;
    const sample = items => {
        if (items.length <= maxPerClass) return items;
        const pool = [...items];
        for (let i = pool.length - 1; i > 0; i--) {
            const j = Math.floor(rand() * (i + 1));
            [pool[i], pool[j]] = [pool[j], pool[i]];
        }
        return pool.slice(0, maxPerClass);
    };
    data = [...sample(data.filter(row => row.y === 1)), ...sample(data.filter(row => row.y === 0))];

    // Split by registered domain to keep pages from the same site out of both sets.
    const domains = new Map();
    for (const row of data) {
        let host = '';
        try {
            const hostname = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(row.url) ? row.url : `https://${row.url}`).hostname.toLowerCase();
            const { label, suffix } = splitHost(hostname);
            host = suffix ? `${label}.${suffix}` : hostname;
        }
        catch { continue; }
        if (!domains.has(host)) domains.set(host, []);
        domains.get(host).push(row);
    }
    const groups = [...domains.values()];
    for (let i = groups.length - 1; i > 0; i--) {
        const j = Math.floor(rand() * (i + 1));
        [groups[i], groups[j]] = [groups[j], groups[i]];
    }
    const test = [], tr = [];
    const testTarget = Math.max(2, Math.round(data.length * 0.2));
    for (const group of groups) {
        if (test.length < testTarget) test.push(...group);
        else tr.push(...group);
    }
    if (!tr.length || !test.length) throw new Error('Could not create a domain-separated train/holdout split.');

    const d = FEATURE_NAMES.length;
    const mean = new Array(d).fill(0), std = new Array(d).fill(0);
    tr.forEach(x => x.f.forEach((v, j) => { mean[j] += v / tr.length; }));
    tr.forEach(x => x.f.forEach((v, j) => { std[j] += (v - mean[j]) ** 2 / tr.length; }));
    for (let j = 0; j < d; j++) std[j] = Math.sqrt(std[j]) || 1;
    const z = x => x.map((v, j) => (v - mean[j]) / std[j]);

    const X = tr.map(x => z(x.f)), Y = tr.map(x => x.y);
    const w = new Array(d).fill(0); let b = 0;

    for (let e = 0; e < epochs; e++) {
        const gw = new Array(d).fill(0); let gb = 0;
        for (let i = 0; i < X.length; i++) {
            let s = b; for (let j = 0; j < d; j++) s += w[j] * X[i][j];
            const err = sigmoid(s) - Y[i];
            for (let j = 0; j < d; j++) gw[j] += err * X[i][j];
            gb += err;
        }
        for (let j = 0; j < d; j++) w[j] -= lr * (gw[j] / X.length + l2 * w[j]);
        b -= lr * gb / X.length;
    }

    const predict = f => { const zz = z(f); let s = b; for (let j = 0; j < d; j++) s += w[j] * zz[j]; return sigmoid(s); };
    const holdout = metrics(test.map(t => t.y), test.map(t => predict(t.f)));

    const model = {
        version: '1.0.0',
        type: 'logistic-regression',
        trainedAt: new Date().toISOString(),
        source,
        samples: { train: tr.length, holdout: test.length },
        holdout,
        features: FEATURE_NAMES,
        weights: w.map(v => +v.toFixed(5)),
        bias: +b.toFixed(5),
        mean: mean.map(v => +v.toFixed(5)),
        std: std.map(v => +v.toFixed(5)),
    };
    Object.defineProperties(model, {
        trainDomains: { value: [...new Set(tr.map(row => {
            try {
                const hostname = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(row.url) ? row.url : `https://${row.url}`).hostname.toLowerCase();
                const { label, suffix } = splitHost(hostname);
                return suffix ? `${label}.${suffix}` : hostname;
            } catch { return null; }
        }).filter(Boolean))], enumerable: false },
        holdoutRows: { value: test.map(row => ({ url: row.url, label: row.y })), enumerable: false },
        holdoutDomains: { value: [...new Set(test.map(row => {
            try {
                const hostname = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(row.url) ? row.url : `https://${row.url}`).hostname.toLowerCase();
                const { label, suffix } = splitHost(hostname);
                return suffix ? `${label}.${suffix}` : hostname;
            } catch { return null; }
        }).filter(Boolean))], enumerable: false },
    });
    return model;
}

module.exports = { train, MODEL_PATH, loadCSV };

if (require.main === module) {
    const i = process.argv.indexOf('--csv');
    const rows = i > -1 ? loadCSV(process.argv[i + 1]) : generateCorpus();
    const model = train({ rows, source: i > -1 ? path.basename(process.argv[i + 1]) : 'synthetic-bootstrap-corpus' });
    if (i > -1) {
        const { analyzeURL } = require('../server');
        const rulePredictions = model.holdoutRows.map(row => analyzeURL(row.url).score >= 45 ? 1 : 0);
        model.holdout.rules = metrics(model.holdoutRows.map(row => row.label), rulePredictions);
        model.evaluation = { strategy: 'registrable-domain-separated 80/20 holdout', holdoutDomains: model.holdoutDomains.length };
    }
    fs.writeFileSync(MODEL_PATH, JSON.stringify(model, null, 2));
    console.log(`Trained on ${model.samples.train} URLs (${model.source}); hold-out ${model.samples.holdout}`);
    console.log('ML hold-out metrics:', JSON.stringify({ accuracy: model.holdout.accuracy, precision: model.holdout.precision, recall: model.holdout.recall, f1: model.holdout.f1, confusion: model.holdout.confusion }));
    if (model.holdout.rules) console.log('Rule-engine metrics on the same unseen domains:', JSON.stringify(model.holdout.rules));
    if (model.evaluation) console.log('Evaluation split:', JSON.stringify(model.evaluation));
    if (model.source.startsWith('synthetic'))
        console.log('NOTE: hold-out is synthetic-vs-synthetic, so it overstates real-world accuracy. Retrain on real data with --csv.');
    console.log('Saved ->', MODEL_PATH);
}
