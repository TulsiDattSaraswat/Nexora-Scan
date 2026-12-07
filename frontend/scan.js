
// ============================================================
//  Nexora — scan.js  (Improved)
// ============================================================

// Backend URL. Served from localhost -> talk to a local backend (node server.js);
// otherwise use the deployed Render backend. Override with window.PIXSAFE_API_BASE.
const API_BASE = window.PIXSAFE_API_BASE
    || (['localhost', '127.0.0.1'].includes(location.hostname) ? 'http://localhost:3000' : 'https://nexora-scan.onrender.com');
// Session tokens are kept only in memory for legacy bearer fallback; new sessions use HttpOnly cookies.
let authToken = '';
let csrfToken = '';
try { localStorage.removeItem('pixsafe_token'); } catch { /* storage may be unavailable */ }
let currentReportId = null;
let currentUser = null;
let accountScanCursor = null;

function loadLocalJSON(key, fallback, isValid) {
    try {
        const raw = localStorage.getItem(key);
        if (raw === null) return fallback;
        const value = JSON.parse(raw);
        if (isValid(value)) return value;
    } catch { /* corrupted or unavailable storage: recover with defaults */ }
    try { localStorage.removeItem(key); } catch { /* storage may be disabled */ }
    return fallback;
}

function saveLocalJSON(key, value) {
    try { localStorage.setItem(key, JSON.stringify(value)); }
    catch (error) { console.warn(`Could not save ${key} in browser storage.`, error); }
}

let history = loadLocalJSON('pixsafe_history', [], value => Array.isArray(value) && value.every(item =>
    item && typeof item === 'object' && typeof item.target === 'string' && item.target.length <= 4096 &&
    ['URL', 'IMAGE'].includes(item.type) && ['SAFE', 'SUSPICIOUS', 'DANGER', 'UNKNOWN'].includes(item.verdict) &&
    Number.isFinite(item.score) && item.score >= 0 && item.score <= 100 && typeof item.date === 'string' && item.date.length <= 100));
let stats = loadLocalJSON('pixsafe_stats', { total: 0, safe: 0, harmful: 0 }, value =>
    value && typeof value === 'object' && ['total', 'safe', 'harmful'].every(k => Number.isSafeInteger(value[k]) && value[k] >= 0 && value[k] <= 1_000_000_000));

// Stores base64 + mime of current image so we can send it to backend
let currentImageData = null;
let animationTimer = null;
let animationResolve = null;
let animationRun = 0;

const SCAN_STAGES = [
    "Reading File Structure...",
    "Extracting Metadata Headers...",
    "Running Heuristic Analysis...",
    "Checking Threat Signatures...",
    "Finalizing Threat Assessment..."
];

window.onload = () => {
    if (document.getElementById('statTotal')) {
        updateStatsUI();
        renderHistory();
    }
    document.getElementById('urlInput')?.addEventListener('keydown', event => {
        if (event.key === 'Enter') scanURL();
    });
    document.getElementById('loginForm')?.addEventListener('submit', login);
    document.getElementById('registerForm')?.addEventListener('submit', register);
    if (document.getElementById('authForms')) refreshAccount();
};

async function requestJSON(path, options) {
    const headers = { ...(options?.headers || {}) };
    const method = String(options?.method || 'GET').toUpperCase();
    if (authToken) headers.Authorization = `Bearer ${authToken}`;
    else if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
        const csrf = csrfToken || readCsrfToken();
        if (csrf) headers['X-CSRF-Token'] = csrf;
    }
    const response = await fetch(`${API_BASE}${path}`, { ...options, headers, credentials: 'include', signal: AbortSignal.timeout(30_000) });
    let data;
    try { data = await response.json(); } catch { data = {}; }
    if (!response.ok) {
        const error = new Error(data.error || `Request failed (${response.status}).`);
        error.statusCode = response.status;
        throw error;
    }
    return data;
}

function readCsrfToken() {
    const cookie = String(document.cookie || '').split(';').map(part => part.trim()).find(part => part.startsWith('pixsafe_csrf='));
    if (!cookie) return '';
    try { return decodeURIComponent(cookie.slice('pixsafe_csrf='.length)); } catch { return ''; }
}

// Escape anything that came from the user / network before putting it in innerHTML
function esc(v) {
    return String(v ?? '').replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
}

// ============================================================
//  TAB SWITCHING
// ============================================================
function switchTab(type) {
    document.querySelectorAll('.scan-tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.scan-pane').forEach(p => p.classList.remove('active'));

    if (type === 'url') {
        document.getElementById('tab-url').classList.add('active');
        document.getElementById('pane-url').classList.add('active');
    } else {
        document.getElementById('tab-img').classList.add('active');
        document.getElementById('pane-image').classList.add('active');
    }
}

// ============================================================
//  FILE HANDLING
// ============================================================
function handleDrag(e) {
    e.preventDefault();
    document.getElementById('dropZone').classList.add('dragover');
}

function handleDragLeave(e) {
    e.preventDefault();
    document.getElementById('dropZone').classList.remove('dragover');
}

function handleDrop(e) {
    e.preventDefault();
    document.getElementById('dropZone').classList.remove('dragover');
    const file = e.dataTransfer.files[0];
    handleFile(file);
}

function handleDropKeydown(event) {
    if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        document.getElementById('fileInput').click();
    }
}

function handleFile(file) {
    const error = document.getElementById('fileError');
    if (error) error.remove();
    if (!file) return;
    const extension = (file.name.split('.').pop() || '').toLowerCase();
    const mimeByExtension = { jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', gif: 'image/gif', webp: 'image/webp', bmp: 'image/bmp', svg: 'image/svg+xml' };
    const supportedMimes = new Set(Object.values(mimeByExtension));
    const declaredMime = supportedMimes.has(file.type) ? file.type : mimeByExtension[extension];
    if (!declaredMime) {
        currentImageData = null;
        document.getElementById('imgScanBtn').disabled = true;
        showFileError('Please choose an image file.');
        return;
    }
    currentImageData = null;
    document.getElementById('imgScanBtn').disabled = true;

    // Size guard — 10MB max
    if (file.size > 10 * 1024 * 1024) {
        currentImageData = null;
        document.getElementById('imgScanBtn').disabled = true;
        showFileError('File too large (max 10MB).');
        return;
    }

    const reader = new FileReader();
    reader.onload = (e) => {
        const dataURL = e.target.result;

        // Save for backend — split off the "data:image/png;base64," prefix
        const base64 = dataURL.split(',')[1];
        const mimeType = declaredMime;

        currentImageData = { base64, mimeType, fileName: file.name, fileSize: file.size };

        // Show preview
        const preview = document.getElementById('previewImg');
        if (mimeType === 'image/svg+xml') {
            // Never render untrusted SVG in the page; scan its bytes as text instead.
            preview.removeAttribute('src');
            preview.style.display = 'none';
        } else {
            preview.src = dataURL;
            preview.style.display = 'block';
        }

        document.querySelector('.drop-icon').style.display = 'none';
        document.querySelector('.drop-text').style.display = 'none';

        // Show file info badge
        const sizeKB = (file.size / 1024).toFixed(1);
        showFileBadge(file.name, sizeKB);

        document.getElementById('imgScanBtn').disabled = false;
    };
    reader.onerror = () => showFileError('The selected image could not be read.');
    reader.readAsDataURL(file);
}

function showFileBadge(name, sizeKB) {
    let badge = document.getElementById('fileBadge');
    if (!badge) {
        badge = document.createElement('div');
        badge.id = 'fileBadge';
        badge.style.cssText = `
            margin-top: 8px;
            padding: 6px 12px;
            background: rgba(16,185,129,0.1);
            border: 1px solid rgba(16,185,129,0.3);
            border-radius: 6px;
            font-size: 0.78rem;
            color: #10b981;
            text-align: center;
        `;
        document.getElementById('dropZone').after(badge);
    }
    badge.textContent = `📎 ${name} · ${sizeKB} KB · Ready to scan`;
}

function showFileError(msg) {
    let errEl = document.getElementById('fileError');
    if (!errEl) {
        errEl = document.createElement('div');
        errEl.id = 'fileError';
        errEl.style.cssText = `
            margin-top: 8px; padding: 8px 12px;
            background: rgba(239,68,68,0.1); border: 1px solid rgba(239,68,68,0.3);
            border-radius: 6px; font-size: 0.8rem; color: #ef4444; text-align: center;
        `;
        document.getElementById('dropZone').after(errEl);
    }
    errEl.textContent = '⚠️ ' + msg;
}

// ============================================================
//  SCAN STAGE ANIMATION
// ============================================================
async function runAnalysisAnimation(isImageScan = false) {
    stopAnalysisAnimation();
    const run = animationRun;
    const loaderText = document.querySelector('.loader span');
    const stages = isImageScan ? SCAN_STAGES : SCAN_STAGES.slice(0, -2).concat(["Finalizing Threat Assessment..."]);

    for (const stage of stages) {
        if (run !== animationRun) return;
        if (loaderText) loaderText.innerText = stage;
        await new Promise(resolve => {
            animationResolve = resolve;
            animationTimer = setTimeout(() => {
                animationTimer = null;
                animationResolve = null;
                resolve();
            }, isImageScan ? 700 : 500);
        });
    }
}

function stopAnalysisAnimation() {
    animationRun++;
    if (animationTimer) clearTimeout(animationTimer);
    animationTimer = null;
    const resolve = animationResolve;
    animationResolve = null;
    if (resolve) resolve();
}

// ============================================================
//  URL SCANNER
// ============================================================
async function scanURL() {
    const urlInput = document.getElementById('urlInput').value.trim();
    if (!urlInput) return alert('Please enter a URL');

    let normalizedUrl = urlInput;
    try {
        normalizedUrl = urlInput.trim();
        if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(normalizedUrl)) {
            normalizedUrl = 'https://' + normalizedUrl;
        }

        const parsed = new URL(normalizedUrl);
        if (!['http:', 'https:'].includes(parsed.protocol)) {
            return alert('Only http:// and https:// URLs are supported.');
        }

    } catch (e) {
        return alert('That is not a valid URL. Example: example.com or https://example.com');
    }


    toggleLoading(true);
    const scanButton = document.getElementById('urlScanBtn');
    scanButton.disabled = true;
    runAnalysisAnimation(false); // Don't await — run in parallel

    try {
        const data = await requestJSON('/api/scan-url', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url: normalizedUrl, externalLookup: document.getElementById('externalLookup')?.checked === true })
        });

        const result = {
            target: data.url,
            type: 'URL',
            verdict: data.verdict,
            score: data.score,
            reasons: data.reasons || [],
            ml: data.ml || null,
            threatIntel: data.threatIntel || null,
            savedScanId: data.savedScanId || null,
            date: new Date(data.timestamp || Date.now()).toLocaleString()
        };

        displayResult(result);
        saveScan(result);
        currentReportId = result.savedScanId;
        document.getElementById('reportButton').hidden = !currentReportId;
        if (authToken || csrfToken) refreshAccount();

    } catch (error) {
        handleSystemError(error);
    } finally {
        scanButton.disabled = false;
        toggleLoading(false);
    }
}

// ============================================================
//  IMAGE SCANNER — sends image data to the local heuristic scanner
// ============================================================
async function scanImage() {
    if (!currentImageData) return alert('Please upload an image first!');

    toggleLoading(true);
    const scanButton = document.getElementById('imgScanBtn');
    scanButton.disabled = true;
    runAnalysisAnimation(true); // Don't await — runs in parallel with fetch

    try {
        const data = await requestJSON('/api/scan-image', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                fileName: currentImageData.fileName,
                fileSize: currentImageData.fileSize,
                base64Image: currentImageData.base64,       // ← NEW: actual image data
                mimeType: currentImageData.mimeType      // ← NEW: e.g. "image/png"
            })
        });

        const result = {
            target: currentImageData.fileName,
            type: 'IMAGE',
            verdict: data.verdict,
            score: data.score,
            reasons: data.reasons || [],
            date: new Date(data.timestamp || Date.now()).toLocaleString()
        };

        displayResult(result);
        saveScan(result);
        currentReportId = data.savedScanId || null;
        document.getElementById('reportButton').hidden = !currentReportId;
        if (authToken || csrfToken) refreshAccount();

    } catch (error) {
        handleSystemError(error);
    } finally {
        scanButton.disabled = !currentImageData;
        toggleLoading(false);
    }
}

// ============================================================
//  UI HELPERS
// ============================================================

function toggleLoading(isLoading) {
    document.getElementById('loader').classList.toggle('hidden', !isLoading);
    if (isLoading) {
        stopAnalysisAnimation();
        document.getElementById('resultCard').style.display = 'none';
        document.getElementById('detailsGrid').innerHTML = '';
    } else {
        stopAnalysisAnimation();
    }
}

function displayResult(res) {
    const card = document.getElementById('resultCard');
    const label = document.getElementById('verdictLabel');
    const icon = document.getElementById('verdictIcon');
    const bar = document.getElementById('scoreBar');
    const detailsGrid = document.getElementById('detailsGrid');

    card.style.display = 'block';
    const verdictClass = res.verdict === 'SUSPICIOUS' ? 'warning' : res.verdict.toLowerCase();
    card.className = `result-card ${verdictClass}`;

    label.innerText = res.verdict;
    label.className = `verdict-label ${res.verdict.toLowerCase()}`;
    icon.innerText = res.verdict === 'SAFE' ? '✅' : res.verdict === 'SUSPICIOUS' ? '⚠️' : res.verdict === 'UNKNOWN' ? '❔' : '🚫';
    const badge = document.getElementById('verdictBadge');
    badge.innerText = res.verdict === 'SAFE' ? 'Safe' : res.verdict === 'SUSPICIOUS' ? 'Review' : res.verdict === 'UNKNOWN' ? 'Unverified' : 'Danger';
    badge.className = `verdict-badge ${verdictClass}`;

    bar.style.width = res.score + '%';
    bar.style.backgroundColor = res.verdict === 'SAFE' ? '#10b981' : res.verdict === 'SUSPICIOUS' ? '#d97706' : res.verdict === 'UNKNOWN' ? '#64748b' : '#ef4444';
    bar.style.transition = 'width 0.8s ease';

    // Analysis summary text
    document.getElementById('analysisText').innerText = res.verdict === 'SAFE'
        ? `No high-risk signals were found in this ${res.type.toLowerCase()} check. This is not a guarantee of safety.`
        : res.verdict === 'SUSPICIOUS'
            ? `Some risk signals were found in this ${res.type.toLowerCase()} check. Review the reasons before continuing.`
            : res.verdict === 'UNKNOWN'
                ? `Nexora could not complete all required checks for this ${res.type.toLowerCase()}. Do not treat it as cleared.`
                : `Security alert: ${res.score}% threat score. ${res.type} was flagged by the scanner.`;

    // Severity colour coding for log chips
    const severityColours = {
        '[CRITICAL]': '#ef4444',
        '[HIGH]': '#f97316',
        '[MEDIUM]': '#eab308',
        '[LOW]': '#6b7280',
        '[INFO]': '#60a5fa',
        '[SAFE]': '#10b981',
        '[SUSPICIOUS]': '#d97706',
    };

    if (res.reasons?.length > 0) {
        detailsGrid.innerHTML = res.reasons.map(reason => {
            const tag = Object.keys(severityColours).find(k => reason.startsWith(k)) || '';
            const color = severityColours[tag] || '#888';
            const text = tag ? reason.slice(tag.length).trim() : reason;

            return `
                <div class="detail-chip" style="border-left: 3px solid ${color}; padding-left: 10px;">
                    ${tag ? `<span style="color:${color}; font-weight:600; margin-right:6px; font-size:0.72rem;">${tag}</span>` : ''}
                    <span>${esc(text)}</span>
                </div>
            `;
        }).join('');
    }

    renderMLMeter(res.ml);
}

// ============================================================
//  PERSISTENCE
// ============================================================

function saveScan(res) {
    history.unshift(res);
    if (history.length > 10) history.pop();

    stats.total++;
    if (res.verdict === 'SAFE') stats.safe++; else stats.harmful++;

    saveLocalJSON('pixsafe_history', history);
    saveLocalJSON('pixsafe_stats', stats);

    updateStatsUI();
    renderHistory();
}

function updateStatsUI() {
    document.getElementById('statTotal').innerText = stats.total;
    document.getElementById('statSafe').innerText = stats.safe;
    document.getElementById('statDanger').innerText = stats.harmful;
}

function renderHistory() {
    const list = document.getElementById('historyList');

    if (history.length === 0) {
        list.innerHTML = '<div class="history-empty">Neural database empty. Start a scan above.</div>';
        return;
    }

    list.innerHTML = history.map(item => {
        const itemType = esc(item.type);
        const itemVerdict = ['SAFE', 'SUSPICIOUS', 'DANGER', 'UNKNOWN'].includes(item.verdict) ? item.verdict : 'UNKNOWN';
        const verdictClass = itemVerdict === 'SUSPICIOUS' ? 'warning' : itemVerdict.toLowerCase();
        const name = item.target.length > 35
            ? item.target.substring(0, 32) + '...'
            : item.target;

        const scoreBar = item.score !== undefined
            ? `<div style="
                height:3px; width:100%; background:#1f2937; border-radius:2px; margin-top:4px;
               ">
                <div style="
                    height:3px;
                    width:${item.score}%;
                    background: ${itemVerdict === 'SAFE' ? '#10b981' : itemVerdict === 'SUSPICIOUS' ? '#d97706' : itemVerdict === 'UNKNOWN' ? '#64748b' : '#ef4444'};
                    border-radius:2px;
                "></div>
               </div>`
            : '';

        return `
            <div class="history-item">
                <div style="flex:1; min-width:0;">
                    <strong>${itemType}:</strong>
                    <span title="${esc(item.target)}">${esc(name)}</span>
                    <div style="font-size:0.75rem; color:#888; margin-top:2px;">${esc(item.date)}</div>
                    ${scoreBar}
                </div>
                <span class="history-badge ${verdictClass}" style="flex-shrink:0;">
                    ${esc(itemVerdict)}
                </span>
            </div>
        `;
    }).join('');
}

function handleSystemError(error) {
    console.error('Connection Error:', error);

    // Show inline error instead of alert
    const card = document.getElementById('resultCard');
    card.style.display = 'block';
    card.className = 'result-card unknown';
    document.getElementById('verdictLabel').innerText = 'UNKNOWN';
    document.getElementById('verdictIcon').innerText = '⚠️';
    document.getElementById('verdictBadge').innerText = error.statusCode ? `Unavailable · HTTP ${error.statusCode}` : 'Scan unavailable';
    document.getElementById('verdictBadge').className = 'verdict-badge unknown';
    document.getElementById('scoreBar').style.width = '0%';
    document.getElementById('scoreBar').style.backgroundColor = '#64748b';
    document.getElementById('analysisText').innerText = error.statusCode
        ? 'The API could not process this request. Review the details below and correct the input.'
        : `Could not reach the Nexora API at ${API_BASE}. Check that the backend is running, then try again.`;
    document.getElementById('detailsGrid').innerHTML = `
        <div class="detail-chip" style="border-left: 3px solid #ef4444; padding-left:10px;">
            <span style="color:#ef4444; font-weight:600; font-size:0.72rem;">[ERROR]</span>
            <span>${esc(error.message)}</span>
        </div>
    `;
}

async function authSubmit(path, form) {
    const values = Object.fromEntries(new FormData(form).entries());
    const data = await requestJSON(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(values) });
    authToken = data.token;
    csrfToken = data.csrfToken || '';
    currentUser = data.user;
    if (readCsrfToken()) authToken = '';
    form.reset();
    await refreshAccount();
}

async function login(event) {
    event.preventDefault();
    try { await authSubmit('/api/auth/login', event.currentTarget); }
    catch (error) { document.getElementById('accountMessage').textContent = error.message; }
}

async function register(event) {
    event.preventDefault();
    try {
        const values = Object.fromEntries(new FormData(event.currentTarget).entries());
        const result = await requestJSON('/api/auth/register', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(values) });
        event.currentTarget.reset();
        setAccountMode('login');
        document.getElementById('accountMessage').textContent = result.message;
    }
    catch (error) { document.getElementById('accountMessage').textContent = error.message; }
}

async function logout() {
    try { await requestJSON('/api/auth/logout', { method: 'POST' }); } catch { /* clear local UI even if the server is offline */ }
    authToken = '';
    csrfToken = '';
    currentUser = null;
    try { localStorage.removeItem('pixsafe_token'); } catch { /* storage may be unavailable */ }
    const reportButton = document.getElementById('reportButton');
    if (reportButton) reportButton.hidden = true;
    refreshAccount();
}

async function refreshAccount() {
    const forms = document.getElementById('authForms');
    if (!forms) return;
    if (!authToken && !csrfToken) {
        try { csrfToken = (await requestJSON('/api/auth/csrf')).csrfToken || ''; } catch { /* show guest mode when the API is unavailable */ }
    }
    if (!authToken && !csrfToken && !readCsrfToken()) {
        document.getElementById('authForms').hidden = false;
        document.getElementById('accountDashboard').hidden = true;
        document.getElementById('accountTools').hidden = true;
        document.getElementById('adminTools').hidden = true;
        document.getElementById('logoutBtn').hidden = true;
        document.getElementById('accountMessage').textContent = 'Sign in to sync scan history and view analytics. Account service is available when the server is configured.';
        return;
    }
    try {
        const [me, analytics, scans] = await Promise.all([
            requestJSON('/api/auth/me'), requestJSON('/api/analytics'), requestJSON('/api/scans?limit=50'),
        ]);
        currentUser = me.user;
        document.getElementById('authForms').hidden = true;
        document.getElementById('accountDashboard').hidden = false;
        document.getElementById('accountTools').hidden = false;
        document.getElementById('logoutBtn').hidden = false;
        document.getElementById('accountMessage').textContent = `Signed in as ${currentUser.name} (${currentUser.email}).`;
        document.getElementById('accountTotal').textContent = analytics.total;
        document.getElementById('accountThreats').textContent = analytics.verdicts?.DANGER || 0;
        renderAnalyticsChart(analytics.daily || []);
        accountScanCursor = scans.nextCursor || null;
        renderSavedScans(scans.scans || []);
        document.getElementById('loadMoreScans').hidden = !accountScanCursor;
        const adminTools = document.getElementById('adminTools');
        adminTools.hidden = currentUser.role !== 'admin';
        if (currentUser.role === 'admin') await refreshAdmin();
    } catch (error) {
        if (error.statusCode === 401) logout();
        else document.getElementById('accountMessage').textContent = error.message;
    }
}

function setAccountMode(mode) {
    const loginMode = mode !== 'register';
    const loginForm = document.getElementById('loginForm');
    const registerForm = document.getElementById('registerForm');
    if (!loginForm || !registerForm) return;
    loginForm.hidden = !loginMode;
    registerForm.hidden = loginMode;
    document.querySelectorAll('[data-account-mode]').forEach(button => {
        const active = button.dataset.accountMode === (loginMode ? 'login' : 'register');
        button.classList.toggle('active', active);
        button.setAttribute('aria-selected', String(active));
    });
}

function renderAnalyticsChart(days) {
    const values = Array.from({ length: 14 }, (_, i) => {
        const date = new Date(); date.setUTCDate(date.getUTCDate() - (13 - i));
        const key = date.toISOString().slice(0, 10);
        return days.find(day => day._id === key) || { _id: key, scans: 0, threats: 0 };
    });
    const max = Math.max(1, ...values.map(day => day.scans));
    document.getElementById('analyticsChart').innerHTML = values.map(day => `<div class="chart-day" title="${esc(day._id)}: ${day.scans} scans, ${day.threats} threats"><span style="height:${Math.max(3, day.scans / max * 100)}%"></span><small>${esc(day._id.slice(5))}</small></div>`).join('');
}

async function loadMoreScans() {
    if (!accountScanCursor) return;
    const button = document.getElementById('loadMoreScans');
    button.disabled = true;
    try {
        const page = await requestJSON(`/api/scans?limit=50&before=${encodeURIComponent(accountScanCursor)}`);
        accountScanCursor = page.nextCursor || null;
        renderSavedScans(page.scans || [], true);
        button.hidden = !accountScanCursor;
    } catch (error) { document.getElementById('accountMessage').textContent = error.message; }
    finally { button.disabled = false; }
}

function renderSavedScans(scans, append = false) {
    const container = document.getElementById('savedScans');
    if (!scans.length && !append) { container.innerHTML = '<p>No saved scans yet.</p>'; return; }
    const html = scans.map(scan => `<article class="saved-scan"><div><strong>${esc(scan.type)} · ${esc(scan.verdict)} · ${scan.score}/100</strong><p>${esc(scan.target)}</p><small>${esc(new Date(scan.date).toLocaleString())}</small></div><button class="account-button secondary" onclick="downloadReport('${esc(scan.id)}')">PDF</button></article>`).join('');
    if (append) container.insertAdjacentHTML('beforeend', html); else container.innerHTML = html;
}

async function downloadReport(id = currentReportId) {
    if (!id || (!authToken && !csrfToken && !readCsrfToken())) return;
    try {
        const csrf = csrfToken || readCsrfToken();
        const headers = authToken ? { Authorization: `Bearer ${authToken}` } : (csrf ? { 'X-CSRF-Token': csrf } : {});
        const response = await fetch(`${API_BASE}/api/scans/${encodeURIComponent(id)}/report.pdf`, { headers, credentials: 'include', signal: AbortSignal.timeout(30_000) });
        if (!response.ok) throw new Error('Could not download this report.');
        const url = URL.createObjectURL(await response.blob());
        const link = document.createElement('a'); link.href = url; link.download = `nexora-report-${id}.pdf`; link.click(); URL.revokeObjectURL(url);
    } catch (error) { document.getElementById('accountMessage').textContent = error.message; }
}
function downloadCurrentReport() { return downloadReport(); }

async function refreshAdmin() {
    try {
        const [overview, users] = await Promise.all([requestJSON('/api/admin/overview'), requestJSON('/api/admin/users')]);
        document.getElementById('adminSummary').innerHTML = [['Users', overview.users], ['Scans', overview.scans], ['Threats', overview.threats]].map(([label, value]) => `<div><strong>${value}</strong><span>${label}</span></div>`).join('');
        document.getElementById('adminUsers').innerHTML = `<h4>Users</h4>${users.users.map(user => `<article class="saved-scan"><div><strong>${esc(user.name)} · ${esc(user.role)}</strong><p>${esc(user.email)} · ${user.scanCount} scans</p></div><button class="account-button secondary" onclick="setUserRole('${esc(user.id)}','${user.role === 'admin' ? 'user' : 'admin'}')">${user.role === 'admin' ? 'Make user' : 'Make admin'}</button></article>`).join('')}`;
    } catch (error) { document.getElementById('adminUsers').textContent = error.message; }
}

async function setUserRole(id, role) {
    try { await requestJSON(`/api/admin/users/${encodeURIComponent(id)}/role`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ role }) }); await refreshAdmin(); }
    catch (error) { document.getElementById('adminUsers').textContent = error.message; }
}

function clearHistory() {
    if (confirm('Permanently wipe all security logs?')) {
        history = [];
        stats = { total: 0, safe: 0, harmful: 0 };
        try {
            localStorage.removeItem('pixsafe_history');
            localStorage.removeItem('pixsafe_stats');
        } catch (error) { console.warn('Could not clear Nexora history.', error); }
        updateStatsUI();
        renderHistory();
    }
}


// ============================================================
//  LOCAL ML PROBABILITY METER
// ============================================================
function renderMLMeter(ml) {
    const meter = document.getElementById('mlMeter');
    if (!meter) return;
    if (!ml || ml.evaluated === false || typeof ml.probability !== 'number') {
        meter.style.display = 'none';
        return;
    }
    const pct = Math.min(99, Math.max(1, Math.round(ml.probability * 100)));
    meter.style.display = 'block';
    document.getElementById('mlPct').innerText = pct + '%';
    const fill = document.getElementById('mlFill');
    fill.style.width = pct + '%';
    fill.style.background = pct >= 65 ? '#dc2626' : pct >= 40 ? '#d97706' : '#16a34a';
    document.getElementById('mlSignals').innerHTML = (ml.topSignals || [])
        .map(signal => `<span class="ml-chip">${esc(signal.label)}</span>`).join('');
}
