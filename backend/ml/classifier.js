/**
 * Nexora ML — runtime classifier.
 * Loads the reviewed ml/model.json and exposes:
 *   predictURL(url)      -> probability + top contributing signals (explainable)
 *   fuseURLResult(h, ml) -> merges the heuristic engine verdict with the ML opinion
 */
const fs = require('fs');
const { extractFeatures, FEATURE_NAMES, FEATURE_LABELS, SHORTENERS, parseURL } = require('./features');
const { MODEL_PATH } = require('./train');

let model = null;

function loadModel() {
    if (model) return model;
    if (!fs.existsSync(MODEL_PATH)) {
        throw new Error('ml/model.json is missing. Restore a reviewed model before starting the API.');
    }
    model = JSON.parse(fs.readFileSync(MODEL_PATH, 'utf8'));
    // guard against a stale model trained with a different feature set
    if (JSON.stringify(model.features) !== JSON.stringify(FEATURE_NAMES))
        throw new Error('ml/model.json does not match current features — run: npm run train');
    return model;
}

const sigmoid = z => 1 / (1 + Math.exp(-Math.max(-30, Math.min(30, z))));

function predictURL(url) {
    const m = loadModel();
    const f = extractFeatures(url);
    if (!f) {
        return { probability: 0.95, verdict: 'MALICIOUS', topSignals: [{ label: 'URL could not be parsed', impact: 1 }], modelVersion: m.version };
    }
    const z = f.map((v, j) => (v - m.mean[j]) / m.std[j]);
    const contrib = z.map((v, j) => v * m.weights[j]);
    const p = sigmoid(contrib.reduce((a, c) => a + c, m.bias));

    // Explainability: features pushing the score toward "malicious"
    const top = contrib
        .map((c, j) => ({ name: FEATURE_NAMES[j], label: FEATURE_LABELS[FEATURE_NAMES[j]], impact: c, raw: f[j] }))
        .filter(x => x.impact > 0.25 && x.raw > 0)
        .sort((a, b) => b.impact - a.impact)
        .slice(0, 4)
        .map(x => ({ label: x.label, impact: +x.impact.toFixed(2) }));

    return {
        probability: +p.toFixed(4),
        verdict: p >= 0.5 ? 'MALICIOUS' : 'BENIGN',
        topSignals: top,
        modelVersion: m.version,
    };
}

function modelInfo() {
    const m = loadModel();
    return {
        ready: true, type: m.type, version: m.version, trainedAt: m.trainedAt,
        trainedOn: m.source, samples: m.samples, holdout: m.holdout, evaluation: m.evaluation,
        note: m.source.startsWith('synthetic')
            ? 'Bootstrap model trained on generated data; retrain on real URLs for production accuracy.'
            : undefined,
    };
}

/**
 * Conservative fusion: ML can only *raise* concern, never silence the rule engine.
 * Whitelist / blacklist short-circuits are respected and skip ML.
 */
function fuseURLResult(h, ml) {
    if (h.shortCircuit) return { ...h, ml: { evaluated: false, reason: `Skipped — domain is on the ${h.shortCircuit}` } };

    const mlPct = Math.min(99, Math.max(1, Math.round(ml.probability * 100))); // never claim certainty
    let { score, verdict } = h;
    const reasons = [...h.reasons];
    const details = [...h.details];

    if (ml.probability >= 0.5) {
        // >= 0.65 -> DANGER (score >= 65, above the engine's own 45 cut-off, so label and bar agree).
        // 0.5-0.65 -> borderline: surface the warning but keep the score below the DANGER cut-off.
        const danger = ml.probability >= 0.65;
        const sev = ml.probability >= 0.8 ? 'high' : 'medium';
        const top = ml.topSignals.map(s => s.label).join('; ');
        const line = `ML model: ${mlPct}% probability of phishing${danger ? '' : ' (borderline)'}${top ? ` — ${top}` : ''}`;
        reasons.unshift(`[ML] ${line}`);
        details.unshift({ label: line, severity: sev, points: 0 });
        score = danger ? Math.max(score, mlPct) : Math.max(score, Math.min(mlPct, 44));
        if (danger) verdict = 'DANGER';
        else if (verdict === 'SAFE') verdict = 'SUSPICIOUS';
    } else if (verdict === 'SAFE') {
        reasons.push(`[ML] ML model: ${mlPct}% probability of phishing — looks benign`);
    }
    const host = (parseURL(h.url || '') || {}).hostname;
    if (host && SHORTENERS.has(host.replace(/^www\./, ''))) {
        const line = 'URL shortener — the real destination is hidden and was NOT analyzed; treat with caution';
        reasons.push(`[MEDIUM] ${line}`);
        details.push({ label: line, severity: 'medium', points: 0 });
        if (verdict === 'SAFE') verdict = 'SUSPICIOUS';
    }
    return { ...h, score, verdict, reasons, details, ml: { evaluated: true, ...ml } };
}

module.exports = { predictURL, fuseURLResult, modelInfo, loadModel };
