#!/usr/bin/env node
// Combine verified live PhishTank URLs with a Tranco popularity list.
// Output rows are labeled 1 (phishing) or 0 (popular-domain benign candidate).
const fs = require('fs');
const path = require('path');
const { parseCSVLine, csvEscape } = require('./csv');
const { splitHost } = require('./features');

function rowsFromCSV(file) {
    return fs.readFileSync(file, 'utf8').split(/\r?\n/).filter(Boolean).map(parseCSVLine);
}

function urlHost(value) {
    try {
        const raw = /^[a-z][a-z0-9+.-]*:\/\//i.test(value) ? value : `https://${value}`;
        const host = new URL(raw).hostname.toLowerCase();
        const { label, suffix } = splitHost(host);
        return suffix ? `${label}.${suffix}` : host;
    } catch { return ''; }
}

function shuffle(items, seed = 239) {
    let state = seed >>> 0;
    const random = () => {
        state += 0x6D2B79F5;
        let t = state;
        t = Math.imul(t ^ t >>> 15, t | 1);
        t ^= t + Math.imul(t ^ t >>> 7, t | 61);
        return ((t ^ t >>> 14) >>> 0) / 4294967296;
    };
    for (let i = items.length - 1; i > 0; i--) {
        const j = Math.floor(random() * (i + 1));
        [items[i], items[j]] = [items[j], items[i]];
    }
    return items;
}

function seededRandom(seed = 731) {
    let state = seed >>> 0;
    return () => {
        state += 0x6D2B79F5;
        let t = state;
        t = Math.imul(t ^ t >>> 15, t | 1);
        t ^= t + Math.imul(t ^ t >>> 7, t | 61);
        return ((t ^ t >>> 14) >>> 0) / 4294967296;
    };
}

function prepare(phishFile, trancoFile, outputFile) {
    const phishRows = rowsFromCSV(phishFile);
    const phishHeader = phishRows.shift().map(value => value.trim().toLowerCase());
    const urlIndex = phishHeader.indexOf('url');
    const verifiedIndex = phishHeader.indexOf('verified');
    const onlineIndex = phishHeader.indexOf('online');
    if (urlIndex < 0) throw new Error('PhishTank CSV must have a url column.');

    const phishing = new Map();
    for (const row of phishRows) {
        if (verifiedIndex >= 0 && row[verifiedIndex].toLowerCase() !== 'yes') continue;
        if (onlineIndex >= 0 && row[onlineIndex].toLowerCase() !== 'yes') continue;
        const url = (row[urlIndex] || '').trim();
        const host = urlHost(url);
        if (host) {
            if (!phishing.has(host)) phishing.set(host, new Set());
            if (phishing.get(host).size < 5) phishing.get(host).add(url);
        }
    }
    if (phishing.size < 2) throw new Error('PhishTank CSV has fewer than two verified online phishing domains.');

    const negatives = new Map();
    const random = seededRandom();
    const benignPaths = ['', '', '/about', '/products', '/help/contact', '/resources/guides/start', '/category/news', '/login', '/signin', '/account/login', '/account/verify', '/secure/login', '/settings/security'];
    for (const [rank, domain] of rowsFromCSV(trancoFile)) {
        if (!/^\d+$/.test((rank || '').trim())) continue;
        const host = urlHost((domain || '').trim());
        if (!host || phishing.has(host) || negatives.has(host)) continue;
        const prefix = random() < 0.6 ? 'www.' : '';
        const paths = new Set([benignPaths[Math.floor(random() * benignPaths.length)], benignPaths[Math.floor(random() * benignPaths.length)]]);
        negatives.set(host, [...paths].map(pathname => `https://${prefix}${domain.trim()}${pathname}`));
    }
    // Seed real-looking legitimate destinations that naturally contain common phishing words.
    const knownLegitimateURLs = [
        'https://accounts.google.com/signin', 'https://login.microsoftonline.com/common/oauth2/authorize',
        'https://github.com/login', 'https://www.facebook.com/login', 'https://www.amazon.com/ap/signin',
        'https://www.paypal.com/signin', 'https://www.flipkart.com/account/login', 'https://portal.sbi.co.in/account/overview',
        'https://www.irctc.co.in/nget/train-search', 'https://www.wikipedia.org/wiki/Cat',
        'https://www.linkedin.com/login', 'https://www.apple.com/shop/sign-in',
    ];
    for (const url of knownLegitimateURLs) {
        const host = urlHost(url);
        if (host) negatives.set(host, [url]);
    }
    const positiveRows = shuffle([...phishing.entries()].flatMap(([host, urls]) => [...urls].map(url => ({ host, url, label: 1 })))).slice(0, 10000);
    const count = positiveRows.length;
    const curatedSet = new Set(knownLegitimateURLs);
    const allNegativeRows = [...negatives.entries()].flatMap(([host, urls]) => urls.map(url => ({ host, url, label: 0 })));
    const curatedRows = allNegativeRows.filter(row => curatedSet.has(row.url));
    const otherRows = shuffle(allNegativeRows.filter(row => !curatedSet.has(row.url)));
    const negativeRows = [...curatedRows, ...otherRows.slice(0, Math.max(0, count - curatedRows.length))];
    if (negativeRows.length < count) throw new Error(`Not enough distinct Tranco domains; need ${count}, found ${negativeRows.length}.`);

    const output = ['url,label,source', ...[...positiveRows, ...negativeRows].map(row =>
        `${csvEscape(row.url)},${row.label},${row.label ? 'phishtank' : 'tranco'}`)];
    fs.mkdirSync(path.dirname(path.resolve(outputFile)), { recursive: true });
    fs.writeFileSync(outputFile, `${output.join('\n')}\n`, 'utf8');
    return { positives: positiveRows.length, negatives: negativeRows.length, outputFile };
}

if (require.main === module) {
    const [, , phishFile, trancoFile, outputFile] = process.argv;
    if (!phishFile || !trancoFile || !outputFile) {
        console.error('Usage: node ml/prepare-training-data.js <phishtank.csv> <tranco.csv> <output.csv>');
        process.exit(2);
    }
    try {
        const result = prepare(phishFile, trancoFile, outputFile);
        console.log(`Prepared ${result.positives} phishing and ${result.negatives} popular-domain URLs.`);
        console.log(`Saved: ${result.outputFile}`);
        console.log('Review the source data and retain its download date before using the model in production.');
    } catch (error) {
        console.error(error.message);
        process.exit(1);
    }
}

module.exports = { prepare };
