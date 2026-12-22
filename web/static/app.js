/* VPS Manager - shared front-end helpers.
 *
 * Loaded as a classic (non-deferred) script from base.html, right before the
 * page-specific scripts, so everything declared here is a global that inline
 * onclick handlers and page scripts can call at parse time.
 *
 * Server-side values arrive through window.VPS_CONFIG (inline JSON in base.html)
 * and the csrf-token <meta> tag.
 */

const VPS = window.VPS_CONFIG || {};
const csrfToken = (document.querySelector('meta[name="csrf-token"]') || {}).content || '';

/* Editor pages set window.vpsHasUnsavedEdits to a function. */
function hasUnsavedEdits() {
    return typeof window.vpsHasUnsavedEdits === 'function' && !!window.vpsHasUnsavedEdits();
}

/* Close a dialog on a click on its backdrop. Only when the press started there
 * too: selecting text and releasing the button outside the dialog also gives a
 * click event on the backdrop. */
function onBackdropClick(overlay, close) {
    if (!overlay) return;
    let pressed = false;
    overlay.addEventListener('mousedown', function (e) { pressed = e.target === overlay; });
    overlay.addEventListener('click', function (e) {
        if (e.target === overlay && pressed) close();
        pressed = false;
    });
}

/* ------------------------------------------------------------------------ *
 * Global fetch wrapper
 *  - same-origin requests get X-Requested-With (so the server answers 401 JSON
 *    instead of redirecting to /login) and, for non-GET, X-CSRFToken
 *  - 401 {login_url}  -> redirect to the login page
 *  - 400 {csrf_expired} -> explain that the page must be reloaded
 * EventSource (updates page) does not go through fetch and is unaffected.
 * ------------------------------------------------------------------------ */
(function installFetchWrapper() {
    if (!window.fetch || window.fetch.__vpsWrapped) return;
    const nativeFetch = window.fetch.bind(window);
    let redirecting = false;
    let csrfToastShown = false;
    let loginToastShown = false;

    function isSameOrigin(input) {
        try {
            const raw = (typeof input === 'string') ? input
                : (input instanceof URL) ? input.href
                : (input && input.url) || '';
            return new URL(raw, location.href).origin === location.origin;
        } catch (e) {
            return false;
        }
    }

    const wrapped = async function (input, init) {
        const sameOrigin = isSameOrigin(input);
        if (sameOrigin) {
            init = Object.assign({}, init || {});
            const isRequest = (typeof Request !== 'undefined') && (input instanceof Request);
            const method = String(init.method || (isRequest ? input.method : 'GET')).toUpperCase();
            const headers = new Headers(init.headers || (isRequest ? input.headers : undefined));
            if (!headers.has('X-Requested-With')) headers.set('X-Requested-With', 'XMLHttpRequest');
            if (method !== 'GET' && method !== 'HEAD' && !headers.has('X-CSRFToken') && csrfToken) {
                headers.set('X-CSRFToken', csrfToken);
            }
            init.headers = headers;
        }

        const res = await nativeFetch(input, init);

        if (sameOrigin && (res.status === 401 || res.status === 400)) {
            const ct = res.headers.get('content-type') || '';
            if (ct.indexOf('application/json') !== -1) {
                try {
                    const data = await res.clone().json();
                    if (res.status === 401 && data && data.login_url && hasUnsavedEdits()) {
                        // Redirecting now would throw away what was typed
                        if (!loginToastShown) {
                            loginToastShown = true;
                            showToast('Your session has ended and nothing was saved. Copy your changes before you log in again.', 'error', {
                                duration: 60000,
                                action: { label: 'Log in', onClick: function () { location.href = data.login_url; } },
                                onClose: function () { loginToastShown = false; },
                            });
                        }
                    } else if (res.status === 401 && data && data.login_url && !redirecting) {
                        redirecting = true;
                        showToast('Your session has ended. Redirecting to login…', 'warning');
                        setTimeout(function () { location.href = data.login_url; }, 600);
                    } else if (data && data.csrf_expired && !csrfToastShown) {
                        csrfToastShown = true;
                        showToast('Session security token expired — reload the page', 'error', {
                            duration: 15000,
                            action: { label: 'Reload', onClick: function () { location.reload(); } },
                            onClose: function () { csrfToastShown = false; },
                        });
                    }
                } catch (e) { /* not JSON after all */ }
            }
        }
        return res;
    };
    wrapped.__vpsWrapped = true;
    window.fetch = wrapped;
})();

/* Is this response one the global wrapper already explained to the user? */
function isAuthOrCsrfFailure(res, data) {
    return !!(res && data && ((res.status === 401 && data.login_url) || data.csrf_expired));
}

// Logout via a CSRF-protected POST (a GET link could be abused via <img src>
// to force someone out).
function doLogout() {
    const form = document.createElement('form');
    form.method = 'POST';
    form.action = '/logout';
    const input = document.createElement('input');
    input.type = 'hidden';
    input.name = 'csrf_token';
    input.value = csrfToken;
    form.appendChild(input);
    document.body.appendChild(form);
    form.submit();
}

// HTML escaping helper. Also escapes quotes so it is safe inside a quoted
// attribute value (title="..."). NOTE: it does NOT make a value safe inside a
// JS string inside an event-handler attribute (onclick="f('...')"), because
// the browser decodes entities before the JS runs. For those, put the value in
// a data-* attribute and read it with this.dataset.
function escHtml(s) {
    return String(s == null ? '' : s)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

/* Parse a server timestamp. ISO 8601 with an offset/Z ("...+02:00") is an
 * absolute time; without one (older log entries) it is the server's local wall
 * clock and is shown as-is, i.e. interpreted as local. Accepts a space instead
 * of 'T' and any number of fraction digits (Python emits microseconds, which
 * Date.parse does not handle consistently). Returns a Date (maybe invalid). */
function parseServerTime(value) {
    if (value == null || value === '') return new Date(NaN);
    if (typeof value === 'number') return new Date(value);
    const m = /^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d+))?)?)?\s*(Z|[+-]\d{2}(?::?\d{2})?)?$/i.exec(String(value).trim());
    if (!m) return new Date(value);
    const ms = m[7] ? Math.round(Number('0.' + m[7]) * 1000) : 0;
    const parts = [+m[1], +m[2] - 1, +m[3], +(m[4] || 0), +(m[5] || 0), +(m[6] || 0), ms];
    if (!m[8]) return new Date(parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], parts[6]);
    let offsetMin = 0;
    if (m[8].toUpperCase() !== 'Z') {
        const o = /^([+-])(\d{2}):?(\d{2})?$/.exec(m[8]);
        offsetMin = (o[1] === '-' ? -1 : 1) * (Number(o[2]) * 60 + Number(o[3] || 0));
    }
    return new Date(Date.UTC(parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], parts[6]) - offsetMin * 60000);
}

/* Single-pass syntax highlighter for the config editors' overlay.
 * `re` is a global regex whose alternatives are capture groups; classes[i] is
 * the CSS class for group i+1. Every character is emitted exactly once and
 * escaped, so later rules can never match inside markup inserted by earlier
 * ones (the old chained .replace() calls wrapped the quotes of their own
 * class="..." attributes as strings). Returns HTML. */
function highlightTokens(code, re, classes) {
    let out = '';
    let last = 0;
    let m;
    re.lastIndex = 0;
    while ((m = re.exec(code)) !== null) {
        if (m[0] === '') { re.lastIndex++; continue; }
        let g = 0;
        while (g < classes.length && m[g + 1] === undefined) g++;
        out += escHtml(code.slice(last, m.index));
        out += g < classes.length
            ? '<span class="' + classes[g] + '">' + escHtml(m[0]) + '</span>'
            : escHtml(m[0]);
        last = re.lastIndex;
    }
    return out + escHtml(code.slice(last));
}

/* ------------------------------------------------------------------------ *
 * Toasts
 * showToast(message, type = 'success', opts = {duration, action:{label,onClick}})
 * ------------------------------------------------------------------------ */
const TOAST_ICONS = { success: '✓', info: 'i', warning: '!', error: '✕' };
const TOAST_DURATION = { success: 4000, info: 4500, warning: 6500, error: 8000 };

function showToast(message, type, opts) {
    type = type || 'success';
    opts = opts || {};
    const container = document.getElementById('toastContainer');
    if (!container) return;
    const text = String(message == null ? '' : message);
    const toast = document.createElement('div');
    // 'show' matters: bootstrap.min.css hides any `.toast:not(.show)`.
    toast.className = 'toast show ' + type;
    if (type === 'error') toast.setAttribute('role', 'alert');

    const icon = document.createElement('span');
    icon.className = 'toast-icon';
    icon.setAttribute('aria-hidden', 'true');
    icon.textContent = TOAST_ICONS[type] || TOAST_ICONS.info;
    toast.appendChild(icon);

    const body = document.createElement('span');
    body.className = 'toast-msg';
    body.textContent = text;
    toast.appendChild(body);

    let timer = null;
    let closed = false;
    function close() {
        if (closed) return;
        closed = true;
        clearTimeout(timer);
        toast.classList.add('leaving');
        setTimeout(function () { toast.remove(); }, 200);
        if (typeof opts.onClose === 'function') opts.onClose();
    }

    if (opts.action && opts.action.label) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-sm';
        btn.style.marginLeft = '4px';
        btn.textContent = opts.action.label;
        btn.addEventListener('click', function (e) {
            e.stopPropagation();
            close();
            opts.action.onClick && opts.action.onClick();
        });
        toast.appendChild(btn);
    }

    toast.title = 'Click to dismiss';
    toast.addEventListener('click', close);
    container.appendChild(toast);

    // Long messages (e.g. command output) stay up a little longer.
    const base = opts.duration || TOAST_DURATION[type] || 4000;
    const duration = opts.duration ? base : base + Math.min(text.length * 25, 8000);
    let remaining = duration;
    let started = Date.now();
    timer = setTimeout(close, remaining);
    toast.addEventListener('mouseenter', function () {
        clearTimeout(timer);
        remaining -= Date.now() - started;
    });
    toast.addEventListener('mouseleave', function () {
        started = Date.now();
        timer = setTimeout(close, Math.max(remaining, 1500));
    });
    return toast;
}

/* ------------------------------------------------------------------------ *
 * apiCall(url, method = 'GET', body = null, opts = {silent, quietSuccess, onError})
 * Resolves to the parsed JSON on real success (HTTP 2xx and status !== 'error')
 * and to null on any failure. Shows a toast either way unless opts.silent
 * (quietSuccess: only error toasts, for callers that show their own success).
 * Callers can therefore safely do:  const data = await apiCall(...); if (!data) return;
 * ------------------------------------------------------------------------ */
async function apiCall(url, method, body, opts) {
    method = method || 'GET';
    body = (body === undefined) ? null : body;
    opts = opts || {};
    const fetchOpts = { method: method, headers: {} };
    if (body !== null) {
        fetchOpts.headers['Content-Type'] = 'application/json';
        fetchOpts.body = JSON.stringify(body);
    }
    let res;
    try {
        res = await fetch(url, fetchOpts);
    } catch (e) {
        if (!opts.silent) showToast('Connection error', 'error');
        return null;
    }
    let data = null;
    try {
        data = await res.json();
    } catch (e) {
        data = null;
    }
    const ok = res.ok && data !== null && data.status !== 'error';
    if (!ok) {
        if (!opts.silent && !isAuthOrCsrfFailure(res, data)) {
            const msg = (data && data.message) || (res.ok ? 'Unexpected response from server' : 'Request failed (HTTP ' + res.status + ')');
            showToast(msg, 'error');
        }
        if (opts.onError) opts.onError(res, data);
        return null;
    }
    if (!opts.silent && !opts.quietSuccess) showToast(data.message || 'OK', 'success');
    return data;
}

/* ------------------------------------------------------------------------ *
 * withBusy(btn, asyncFn): disable a button (and show a spinner) while the
 * request runs; ignores clicks while busy to prevent double submits.
 * ------------------------------------------------------------------------ */
async function withBusy(btn, fn) {
    const buttons = (Array.isArray(btn) ? btn : [btn]).filter(Boolean);
    if (buttons.some(function (b) { return b.dataset.busy === '1'; })) return undefined;
    buttons.forEach(function (b) {
        b.dataset.busy = '1';
        b.disabled = true;
        b.classList.add('is-busy');
        b.setAttribute('aria-busy', 'true');
    });
    try {
        return await fn();
    } finally {
        buttons.forEach(function (b) {
            delete b.dataset.busy;
            b.disabled = false;
            b.classList.remove('is-busy');
            b.removeAttribute('aria-busy');
        });
    }
}

/* ------------------------------------------------------------------------ *
 * startVisiblePolling(fn, intervalMs, {immediate})
 * Runs fn every intervalMs while the tab is visible; pauses when hidden and
 * refreshes immediately when the tab becomes visible again.
 * Returns {stop()}.
 * ------------------------------------------------------------------------ */
function startVisiblePolling(fn, intervalMs, opts) {
    opts = opts || {};
    let timer = null;
    let stopped = false;
    let running = false;

    function schedule() {
        clearTimeout(timer);
        if (!stopped && !document.hidden) timer = setTimeout(tick, intervalMs);
    }
    async function tick() {
        if (stopped || running || document.hidden) return;
        running = true;
        try { await fn(); } catch (e) { /* keep polling */ }
        running = false;
        schedule();
    }
    function onVisibility() {
        if (stopped) return;
        if (document.hidden) clearTimeout(timer);
        else tick();
    }
    document.addEventListener('visibilitychange', onVisibility);
    if (opts.immediate) tick(); else schedule();
    return {
        stop: function () {
            stopped = true;
            clearTimeout(timer);
            document.removeEventListener('visibilitychange', onVisibility);
        },
    };
}

/* Bulk helper: runs apiCall silently for each item.
 * Returns {ok:[], failed:[], errors:{item: server message}}. */
async function runBulkRequests(items, urlFor) {
    const result = { ok: [], failed: [], errors: {} };
    // The panel itself and its web server last: restarting them breaks the
    // connection the other requests still need.
    items = items.filter(function (n) { return !isPanelCritical(n); }).concat(items.filter(isPanelCritical));
    for (let i = 0; i < items.length; i++) {
        let reason = '';
        const data = await apiCall(urlFor(items[i]), 'POST', null, {
            silent: true,
            onError: function (res, body) {
                reason = (body && body.message) || (res ? 'HTTP ' + res.status : '');
            },
        });
        if (data) {
            result.ok.push(items[i]);
        } else {
            result.failed.push(items[i]);
            result.errors[items[i]] = reason || 'connection error';
        }
    }
    return result;
}

/* Reload after a bulk action: later when the panel itself is restarting, and
 * late enough to read the reason when something failed. */
function reloadAfterBulk(result) {
    const wait = result.failed.length ? 10000 : (result.ok.some(isPanelCritical) ? 6000 : 1500);
    setTimeout(function () { location.reload(); }, wait);
}

function bulkSummaryToast(result, verb, noun) {
    const total = result.ok.length + result.failed.length;
    if (!result.failed.length) {
        showToast(result.ok.length + ' ' + noun + ' ' + verb, 'success');
    } else {
        const errors = result.errors || {};
        const failed = result.failed.map(function (n) { return errors[n] ? n + ' (' + errors[n] + ')' : n; });
        const msg = result.ok.length + ' of ' + total + ' ' + noun + ' ' + verb + '\nFailed: ' + failed.join(', ');
        showToast(msg, result.ok.length ? 'warning' : 'error');
    }
}

/* ------------------------------------------------------------------------ *
 * Chart helpers (shared by dashboard and uptime). Colors come from CSS
 * custom properties so the palette lives in style.css.
 * ------------------------------------------------------------------------ */
function cssVar(name, fallback) {
    const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return v || fallback || '';
}

function chartTheme() {
    const area = parseFloat(cssVar('--chart-area', '0.07'));
    return {
        grid: cssVar('--chart-grid', '#262a33'),
        tick: cssVar('--chart-tick', '#6b7280'),
        cross: cssVar('--chart-cross', '#4b5262'),
        text: cssVar('--text', '#d8dee9'),
        textSecondary: cssVar('--text-2', '#9aa3b2'),
        tooltipBg: cssVar('--surface', '#1c1f26'),
        tooltipBorder: cssVar('--line-strong', '#3a404c'),
        surface: cssVar('--surface', '#1c1f26'),
        warn: cssVar('--warn', '#fbbf24'),
        err: cssVar('--err', '#f87171'),
        areaAlpha: isNaN(area) ? 0.07 : area,
        mono: cssVar('--font-mono', 'monospace'),
        palette: [1, 2, 3, 4, 5, 6, 7, 8].map(function (i) { return cssVar('--chart-' + i); }).filter(Boolean),
        // Categorical series (one colour per entity, fixed order; no status hues)
        cat: [1, 2, 3, 4, 5].map(function (i) { return cssVar('--cat-' + i); }).filter(Boolean),
    };
}

// '#58a6ff' -> 'rgba(88,166,255,a)'
function hexToRgba(hex, alpha) {
    const m = /^#?([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(String(hex).trim());
    if (!m) return hex;
    return 'rgba(' + parseInt(m[1], 16) + ',' + parseInt(m[2], 16) + ',' + parseInt(m[3], 16) + ',' + alpha + ')';
}

function formatClock(ms) {
    const d = new Date(ms);
    return String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0');
}

/* Place ticks on round local clock times (every 15m/30m/1h/2h/3h/4h/6h/12h/24h). */
function clockTicks(axis) {
    const min = axis.min, max = axis.max;
    if (!isFinite(min) || !isFinite(max) || max <= min) return;
    const minute = 60000;
    const steps = [15, 30, 60, 120, 180, 240, 360, 720, 1440].map(function (m) { return m * minute; });
    const maxTicks = axis.width && axis.width < 360 ? 4 : 7;
    const step = steps.find(function (s) { return (max - min) / s <= maxTicks; }) || steps[steps.length - 1];
    const off = new Date(min).getTimezoneOffset() * minute;
    const ticks = [];
    for (let t = Math.ceil((min - off) / step) * step + off; t <= max; t += step) ticks.push({ value: t });
    axis.ticks = ticks;
}

/* Linear time axis (ms since epoch) — no date adapter needed.
 * Callers set min/max to the data range (see fitTimeAxis). */
function timeAxis(theme) {
    return {
        type: 'linear',
        grid: { display: false, color: theme.grid },
        border: { display: false },
        afterBuildTicks: clockTicks,
        ticks: {
            color: theme.tick,
            font: { size: 10.5, family: theme.mono },
            maxRotation: 0,
            callback: function (v) { return formatClock(v); },
        },
    };
}

/* Fit the x axis to the first/last x of all datasets. */
function fitTimeAxis(chart) {
    let min = Infinity, max = -Infinity;
    chart.data.datasets.forEach(function (ds) {
        const d = ds.data;
        if (d && d.length) {
            min = Math.min(min, d[0].x);
            max = Math.max(max, d[d.length - 1].x);
        }
    });
    if (isFinite(min) && isFinite(max) && max > min) {
        chart.options.scales.x.min = min;
        chart.options.scales.x.max = max;
    }
}

function baseTooltip(theme) {
    return {
        backgroundColor: theme.tooltipBg,
        borderColor: theme.tooltipBorder,
        borderWidth: 1,
        titleColor: theme.text,
        bodyColor: theme.textSecondary,
        padding: 8,
        cornerRadius: 4,
        boxWidth: 8,
        boxHeight: 2,
        titleFont: { size: 11.5, family: theme.mono, weight: '400' },
        bodyFont: { size: 12, family: theme.mono },
        callbacks: {
            title: function (items) { return items.length ? formatClock(items[0].parsed.x) : ''; },
        },
    };
}

/* ------------------------------------------------------------------------ *
 * PM2 actions / logs modal
 * ------------------------------------------------------------------------ */
/* Stopping these takes the panel itself down (it is served through the web
 * server / runs as this PM2 process or systemd unit). */
function isPanelCritical(name) {
    const n = String(name || '').replace(/\.service$/, '').toLowerCase();
    return n === 'nginx' || n === 'caddy' || n === 'vps-manager';
}

function stopConfirmText(kind, names) {
    names = [].concat(names);
    const critical = names.filter(isPanelCritical);
    let msg = 'Stop ' + (names.length === 1 ? kind + ' "' + names[0] + '"' : names.length + ' ' + kind + 's:\n' + names.join(', ')) + '?';
    if (critical.length) {
        msg += '\n\nWARNING: ' + critical.join(', ') + (critical.length === 1 ? ' serves' : ' serve') +
            ' this control panel. After stopping it the panel becomes unreachable and cannot start it again; you will need SSH access to recover.';
    }
    return msg;
}

/* After a stop/start/restart, turn the row's Stop button into Start (or back)
 * so the actions match the new state. fnName is the handler the buttons call
 * ('serviceAction', 'pm2Action'); the button keeps its data-name. */
function setRowRunState(row, running, fnName, startClass) {
    if (!row) return;
    const btn = row.querySelector('button[onclick^="' + fnName + '(\'stop\'"], button[onclick^="' + fnName + '(\'start\'"]');
    if (!btn) return;
    btn.setAttribute('onclick', fnName + "('" + (running ? 'stop' : 'start') + "', this.dataset.name, this)");
    btn.textContent = running ? 'Stop' : 'Start';
    btn.className = running ? 'btn btn-sm btn-ghost btn-red' : 'btn btn-sm ' + (startClass || 'btn-primary');
}

async function pm2Action(action, name, btn, confirmed) {
    if (action === 'stop' && !confirmed) {
        showConfirm('Stop process', stopConfirmText('process', name), function () {
            pm2Action(action, name, btn, true);
        }, { destructive: true, confirmLabel: isPanelCritical(name) ? 'Stop anyway' : 'Stop' });
        return;
    }
    const data = await withBusy(btn, function () {
        return apiCall('/pm2/' + encodeURIComponent(action) + '/' + encodeURIComponent(name), 'POST');
    });
    if (!data) return;
    const row = btn ? btn.closest('tr') : null;
    if (row) {
        const statusCell = row.querySelector('td[data-label="Status"]') || row.querySelector('td:nth-child(3)');
        if (statusCell) {
            if (action === 'stop') {
                statusCell.innerHTML = '<span class="badge badge-yellow"><span class="badge-dot yellow"></span>stopped</span>';
            } else {
                statusCell.innerHTML = '<span class="badge badge-green"><span class="badge-dot green"></span>online</span>';
            }
        }
        const running = action !== 'stop';
        row.classList.toggle('problem', !running);
        row.classList.toggle('is-warn', !running);
        setRowRunState(row, running, 'pm2Action');
    } else {
        setTimeout(function () { location.reload(); }, 1500);
    }
}

let _lastFocusBeforeModal = null;
// Request counter for the shared log modal (PM2 logs, per-site web logs):
// only the newest request may write into it, so a slow earlier response can't
// replace the log that was opened later.
let _logModalSeq = 0;

async function showLogs(name) {
    const seq = ++_logModalSeq;
    const modal = document.getElementById('logModal');
    _lastFocusBeforeModal = document.activeElement;
    modal.style.display = 'flex';
    document.getElementById('logModalTitle').textContent = 'Logs: ' + name;
    const content = document.getElementById('logModalContent');
    content.textContent = 'Loading...';
    const closeBtn = modal.querySelector('.vps-modal-close');
    if (closeBtn) closeBtn.focus();
    try {
        const res = await fetch('/pm2/logs/' + encodeURIComponent(name));
        const data = await res.json();
        if (seq !== _logModalSeq) return;
        content.textContent = res.ok ? (data.logs || 'No logs') : (data.message || 'Failed to load logs');
    } catch (e) {
        if (seq !== _logModalSeq) return;
        content.textContent = 'Failed to load logs';
    }
}

function closeLogModal() {
    const modal = document.getElementById('logModal');
    if (!modal) return;
    const wasOpen = modal.style.display === 'flex';
    modal.style.display = 'none';
    _logModalSeq++; // drop responses still in flight
    if (wasOpen && _lastFocusBeforeModal && _lastFocusBeforeModal.focus) {
        try { _lastFocusBeforeModal.focus(); } catch (e) { /* element gone */ }
    }
    _lastFocusBeforeModal = null;
}

/* ------------------------------------------------------------------------ *
 * Confirm dialog
 * showConfirm(title, message, callback, opts = {destructive, confirmLabel})
 * Neutral styling unless destructive (auto-detected from the title when not
 * given). Focus goes to the primary button, Enter confirms, Esc cancels.
 * ------------------------------------------------------------------------ */
let confirmCallback = null;
// opts.onCancel: aangeroepen bij Annuleren, Esc of klik naast de dialoog
let confirmCancelCallback = null;
let _confirmReturnFocus = null;
// Enter only confirms when the key was pressed after the dialog opened: the
// keydown that opened it (e.g. Enter in the command palette) or a held-down,
// auto-repeating Enter must never also confirm it.
let _confirmArmed = false;
let _confirmArmTimer = null;
const DESTRUCTIVE_RE = /\b(reboot|delete|kill|stop|clear|remove|ban|disable|drop|wipe|uninstall|shutdown|unban)\b/i;

function showConfirm(title, message, callback, opts) {
    opts = opts || {};
    // Een openstaande vraag die hierdoor vervangen wordt, telt als geannuleerd
    if (confirmCancelCallback && isConfirmOpen()) {
        const prevCancel = confirmCancelCallback;
        confirmCancelCallback = null;
        prevCancel();
    }
    const overlay = document.getElementById('confirmOverlay');
    const box = overlay.querySelector('.confirm-box');
    const btn = document.getElementById('confirmBtn');
    const destructive = (typeof opts.destructive === 'boolean') ? opts.destructive : DESTRUCTIVE_RE.test(String(title || ''));

    document.getElementById('confirmTitle').textContent = title;
    document.getElementById('confirmMessage').textContent = message;
    box.classList.toggle('is-destructive', destructive);
    btn.className = 'btn ' + (destructive ? 'btn-danger' : 'btn-primary');
    btn.textContent = opts.confirmLabel || 'Confirm';
    const cancelBtn = document.getElementById('confirmCancelBtn');
    if (cancelBtn) cancelBtn.textContent = opts.cancelLabel || 'Cancel';

    confirmCallback = callback;
    confirmCancelCallback = (typeof opts.onCancel === 'function') ? opts.onCancel : null;
    _confirmReturnFocus = document.activeElement;
    overlay.classList.add('active');
    _confirmArmed = false;
    clearTimeout(_confirmArmTimer);
    // Armed in a later task, i.e. after the current event finished dispatching
    _confirmArmTimer = setTimeout(function () { _confirmArmed = true; }, 0);
    setTimeout(function () { btn.focus(); }, 0);
}

function closeConfirm() {
    const overlay = document.getElementById('confirmOverlay');
    const wasOpen = overlay.classList.contains('active');
    overlay.classList.remove('active');
    confirmCallback = null;
    const onCancel = confirmCancelCallback;
    confirmCancelCallback = null;
    _confirmArmed = false;
    clearTimeout(_confirmArmTimer);
    if (wasOpen && _confirmReturnFocus && _confirmReturnFocus.focus && document.contains(_confirmReturnFocus)) {
        try { _confirmReturnFocus.focus(); } catch (e) { /* ignore */ }
    }
    _confirmReturnFocus = null;
    if (wasOpen && onCancel) onCancel();
}

function executeConfirm() {
    const cb = confirmCallback;
    confirmCancelCallback = null;  // bevestigd, dus niet ook "geannuleerd"
    closeConfirm();
    if (cb) cb();
}

function isConfirmOpen() {
    const o = document.getElementById('confirmOverlay');
    return !!(o && o.classList.contains('active'));
}

/* Reboot: an explicit, clearly-labelled action (top-bar menu, command palette,
 * dashboard button) that always goes through the confirm dialog. */
function confirmReboot() {
    closeServerMenu();
    showConfirm('Reboot server',
        'Are you sure you want to reboot the VPS? All services will be temporarily unavailable.',
        function () { apiCall('/reboot', 'POST'); },
        { destructive: true, confirmLabel: 'Reboot' });
}

// Kept for backwards compatibility with older markup.
function rebootFromTopbar() { confirmReboot(); }

/* Server actions menu: clear swap / restart web server (confirm first). */
function confirmClearSwap() {
    closeServerMenu();
    showConfirm('Clear swap',
        'Move everything in swap back into RAM (swapoff + swapon)? This can take a while and needs enough free memory.',
        async function () {
            const data = await apiCall('/swap/clear', 'POST');
            if (data) document.dispatchEvent(new CustomEvent('vps:swap-cleared', { detail: data }));
        },
        { destructive: true, confirmLabel: 'Clear swap' });
}

function confirmRestartWebServer() {
    closeServerMenu();
    const name = VPS.webServer === 'caddy' ? 'Caddy' : 'Nginx';
    const unit = VPS.webServer === 'caddy' ? 'caddy' : 'nginx';
    showConfirm('Restart ' + name,
        'Restart the ' + name + ' web server? Sites (and this panel, if it runs behind ' + name + ') are briefly unavailable.',
        function () { apiCall('/services/restart/' + unit, 'POST'); },
        { confirmLabel: 'Restart' });
}

/* ------------------------------------------------------------------------ *
 * Theme: dark / light. The inline script in _theme_head.html applies the
 * stored choice (or the OS preference) before first paint; here we handle the
 * toggle, follow OS changes while no explicit choice is stored, and notify
 * pages (charts) via the 'vps:themechange' event.
 * ------------------------------------------------------------------------ */
const THEME_KEY = 'vpsm-theme';
const THEME_COLORS = { dark: '#14161a', light: '#f4f5f7' };

function storedTheme() {
    try {
        const t = localStorage.getItem(THEME_KEY);
        return (t === 'light' || t === 'dark') ? t : null;
    } catch (e) { return null; }
}

function systemTheme() {
    return (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) ? 'light' : 'dark';
}

function currentTheme() {
    return document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
}

function applyTheme(theme) {
    const root = document.documentElement;
    const prev = currentTheme();
    root.setAttribute('data-theme', theme);
    root.setAttribute('data-bs-theme', theme);
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', THEME_COLORS[theme] || THEME_COLORS.dark);
    const btn = document.getElementById('themeToggle');
    if (btn) btn.setAttribute('aria-label', theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme');
    if (prev !== theme) document.dispatchEvent(new CustomEvent('vps:themechange', { detail: { theme: theme } }));
}

function setThemePreference(pref) {
    try {
        if (pref === 'light' || pref === 'dark') localStorage.setItem(THEME_KEY, pref);
        else localStorage.removeItem(THEME_KEY);
    } catch (e) { /* storage blocked: still switch for this page */ }
    applyTheme(pref === 'light' || pref === 'dark' ? pref : systemTheme());
}

function toggleTheme() {
    setThemePreference(currentTheme() === 'dark' ? 'light' : 'dark');
}

/* Register a callback for theme switches (e.g. to re-colour Chart.js charts). */
function onThemeChange(cb) {
    document.addEventListener('vps:themechange', function (e) { cb(e.detail && e.detail.theme); });
}

/* ------------------------------------------------------------------------ *
 * Top-bar: copy IP, server menu, mobile sidebar
 * ------------------------------------------------------------------------ */
function copyIp() {
    const ip = document.getElementById('serverIp').textContent;
    if (!navigator.clipboard) { showToast('Clipboard not available', 'error'); return; }
    navigator.clipboard.writeText(ip).then(function () {
        showToast('IP copied', 'success');
    }, function () {
        showToast('Could not copy IP', 'error');
    });
}

function toggleServerMenu(e) {
    if (e) e.stopPropagation();
    const menu = document.getElementById('serverMenu');
    const btn = document.getElementById('serverMenuBtn');
    if (!menu || !btn) return;
    const open = menu.hidden;
    closeNotifDropdown();
    menu.hidden = !open;
    btn.setAttribute('aria-expanded', String(open));
    if (open) {
        const first = menu.querySelector('.menu-item');
        if (first) first.focus();
    }
}

function closeServerMenu() {
    const menu = document.getElementById('serverMenu');
    const btn = document.getElementById('serverMenuBtn');
    if (menu && !menu.hidden) {
        menu.hidden = true;
        if (btn) btn.setAttribute('aria-expanded', 'false');
    }
}

function toggleSidebar(e) {
    if (e) e.stopPropagation();
    const sidebar = document.getElementById('sidebar');
    const open = !sidebar.classList.contains('open');
    if (!open) { closeSidebar(); return; }
    sidebar.classList.add('open');
    document.querySelectorAll('[aria-controls="sidebar"]').forEach(function (b) {
        b.setAttribute('aria-expanded', 'true');
    });
}

function closeSidebar() {
    const sidebar = document.getElementById('sidebar');
    if (!sidebar || !sidebar.classList.contains('open')) return;
    const hadFocus = sidebar.contains(document.activeElement);
    sidebar.classList.remove('open');
    let toggle = null;
    document.querySelectorAll('[aria-controls="sidebar"]').forEach(function (b) {
        b.setAttribute('aria-expanded', 'false');
        if (!toggle && b.offsetParent !== null) toggle = b;
    });
    // On mobile the closed sidebar is hidden: don't leave focus inside it
    if (hadFocus && toggle) toggle.focus();
}

/* ------------------------------------------------------------------------ *
 * Notifications (bell)
 * The badge uses the cheap /api/notifications/unread-count; the full history
 * is only downloaded when the dropdown opens.
 * ------------------------------------------------------------------------ */
const NOTIF_EMPTY = '<div class="empty-state" style="padding:20px;font-size:13px;">No notifications yet</div>';
const NOTIF_SKELETON = '<div class="skeleton-stack" style="padding:14px 16px" aria-busy="true" aria-label="Loading"><div class="skeleton skeleton-line"></div><div class="skeleton skeleton-line"></div><div class="skeleton skeleton-line"></div></div>';

function toggleNotifDropdown(e) {
    if (e) e.stopPropagation();
    const dropdown = document.getElementById('notifDropdown');
    const bell = document.getElementById('notifBell');
    const isOpen = dropdown.style.display === 'flex';
    closeServerMenu();
    dropdown.style.display = isOpen ? 'none' : 'flex';
    if (bell) bell.setAttribute('aria-expanded', String(!isOpen));
    if (!isOpen) loadNotifHistory();
}

function closeNotifDropdown() {
    const dropdown = document.getElementById('notifDropdown');
    if (!dropdown) return;
    dropdown.style.display = 'none';
    const bell = document.getElementById('notifBell');
    if (bell) bell.setAttribute('aria-expanded', 'false');
}

function escNotif(str) {
    return escHtml(str || '');
}

const NOTIF_CATEGORY_COLORS = {
    critical: 'var(--red)', error: 'var(--red)',
    warning: 'var(--yellow)', warnings: 'var(--yellow)',
    security: 'var(--purple)', ddos: 'var(--red)',
    backup: 'var(--cyan)', updates: 'var(--accent)',
    test: 'var(--green)',
};

async function loadNotifHistory() {
    const body = document.getElementById('notifDropdownBody');
    body.innerHTML = NOTIF_SKELETON;
    try {
        const res = await fetch('/api/notifications/history');
        if (!res.ok) throw new Error('HTTP ' + res.status);
        const items = await res.json();
        if (!Array.isArray(items) || !items.length) {
            body.innerHTML = NOTIF_EMPTY;
            return;
        }
        body.innerHTML = items.slice(0, 50).map(function (item, idx) {
            const d = parseServerTime(item.timestamp);
            const time = isNaN(d) ? String(item.timestamp || '') : d.toLocaleDateString('nl-NL', { day: '2-digit', month: '2-digit' }) + ' ' + d.toLocaleTimeString('nl-NL', { hour: '2-digit', minute: '2-digit' });
            const cat = escNotif(item.category);
            const color = NOTIF_CATEGORY_COLORS[item.category] || 'var(--text-muted)';
            const unread = item.read ? '' : ' notif-item-unread';
            const count = item.count > 1 ? ' <span style="opacity:0.5">(' + escHtml(item.count) + 'x)</span>' : '';
            const idAttr = (item.id != null) ? ' data-notif-id="' + escHtml(item.id) + '"' : '';
            return '<div class="notif-item' + unread + '" data-notif-idx="' + idx + '"' + idAttr + '>' +
                '<div class="notif-item-bar" style="background:' + color + '"></div>' +
                '<div class="notif-item-content"><div class="notif-item-body">' + escNotif(item.body) + count + '</div>' +
                '<div class="notif-item-time">' + escHtml(time) + ' &middot; ' + cat + '</div></div>' +
                '<button type="button" class="notif-dismiss-btn" onclick="dismissNotification(event, this)" title="Dismiss" aria-label="Dismiss notification">&times;</button></div>';
        }).join('');
    } catch (e) {
        body.innerHTML = '<div class="empty-state" style="padding:20px;font-size:13px;">Could not load notifications</div>';
    }
}

async function dismissNotification(e, btn) {
    if (e) e.stopPropagation();
    const item = btn && btn.closest ? btn.closest('.notif-item') : null;
    if (!item) return;
    // Prefer the stable id; the positional index is only a legacy fallback.
    const payload = item.dataset.notifId
        ? { id: item.dataset.notifId }
        : { index: parseInt(item.dataset.notifIdx, 10) };
    try {
        const res = await fetch('/api/notifications/dismiss', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
        });
        if (!res.ok) {
            let msg = 'Could not dismiss notification';
            try { msg = (await res.json()).message || msg; } catch (err) { /* ignore */ }
            showToast(msg, 'error');
            loadNotifHistory();
            return;
        }
        item.style.transition = 'opacity 0.2s, max-height 0.3s';
        item.style.opacity = '0';
        item.style.maxHeight = item.offsetHeight + 'px';
        setTimeout(function () { item.style.maxHeight = '0'; item.style.padding = '0'; }, 150);
        setTimeout(function () {
            item.remove();
            const body = document.getElementById('notifDropdownBody');
            if (body && !body.querySelector('.notif-item')) body.innerHTML = NOTIF_EMPTY;
            updateNotifBadge();
        }, 350);
    } catch (err) {
        showToast('Connection error', 'error');
    }
}

function setNotifBadge(unread) {
    const badge = document.getElementById('notifBadge');
    const bell = document.getElementById('notifBell');
    if (!badge) return;
    if (unread > 0) {
        badge.textContent = unread > 99 ? '99+' : String(unread);
        badge.style.display = 'flex';
    } else {
        badge.textContent = '0';
        badge.style.display = 'none';
    }
    if (bell) bell.setAttribute('aria-label', unread > 0 ? 'Notifications (' + unread + ' unread)' : 'Notifications');
}

async function markAllRead(e) {
    if (e) e.stopPropagation();
    try {
        const res = await fetch('/api/notifications/read', { method: 'POST' });
        if (!res.ok) { showToast('Could not mark notifications as read', 'error'); return; }
        setNotifBadge(0);
        document.querySelectorAll('.notif-item-unread').forEach(function (el) { el.classList.remove('notif-item-unread'); });
    } catch (err) {
        showToast('Connection error', 'error');
    }
}

async function clearAllNotifications(e) {
    if (e) e.stopPropagation();
    try {
        const res = await fetch('/api/notifications/clear', { method: 'POST' });
        if (!res.ok) { showToast('Could not clear notifications', 'error'); return; }
        setNotifBadge(0);
        document.getElementById('notifDropdownBody').innerHTML = NOTIF_EMPTY;
    } catch (err) {
        showToast('Connection error', 'error');
    }
}

async function updateNotifBadge() {
    try {
        const res = await fetch('/api/notifications/unread-count');
        if (res.ok) {
            const data = await res.json();
            setNotifBadge(parseInt(data.unread, 10) || 0);
            return;
        }
        if (res.status === 404) {
            // Older backend without the count endpoint.
            const hist = await fetch('/api/notifications/history');
            if (!hist.ok) return;
            const items = await hist.json();
            setNotifBadge(items.filter(function (i) { return !i.read; }).length);
        }
    } catch (e) { /* offline: leave badge as is */ }
}

/* ------------------------------------------------------------------------ *
 * Sidebar groups (collapsible, state remembered per browser)
 * ------------------------------------------------------------------------ */
function toggleSidebarGroup(header) {
    const group = header.closest('.sidebar-group');
    const collapsed = group.classList.toggle('collapsed');
    header.setAttribute('aria-expanded', String(!collapsed));
    saveSidebarState();
}

function saveSidebarState() {
    const state = {};
    document.querySelectorAll('.sidebar-group').forEach(function (g) {
        state[g.dataset.group] = g.classList.contains('collapsed');
    });
    try { localStorage.setItem('sidebarGroups', JSON.stringify(state)); } catch (e) { /* storage blocked */ }
}

function initSidebarGroups() {
    let state = {};
    try { state = JSON.parse(localStorage.getItem('sidebarGroups') || '{}') || {}; } catch (e) { state = {}; }
    document.querySelectorAll('.sidebar-group').forEach(function (g) {
        const hasActive = g.querySelector('.sidebar-group-items a.active');
        if (hasActive) g.classList.remove('collapsed');
        else if (state[g.dataset.group]) g.classList.add('collapsed');
        const header = g.querySelector('.sidebar-group-header');
        if (header) header.setAttribute('aria-expanded', String(!g.classList.contains('collapsed')));
    });
}

/* ------------------------------------------------------------------------ *
 * Command palette
 * ------------------------------------------------------------------------ */
const WS_NAME = VPS.webServer === 'caddy' ? 'Caddy' : 'Nginx';
const WS_UNIT = VPS.webServer === 'caddy' ? 'caddy' : 'nginx';

async function cmdValidateConfig() {
    try {
        const res = await fetch('/api/webserver/validate', { method: 'POST' });
        const data = await res.json().catch(function () { return null; });
        if (!res.ok || !data) {
            if (!isAuthOrCsrfFailure(res, data)) showToast((data && data.message) || 'Validation request failed (HTTP ' + res.status + ')', 'error');
            return;
        }
        if (data.valid) showToast(WS_NAME + ' config OK', 'success');
        else showToast(WS_NAME + ' config invalid' + (data.output ? '\n\n' + String(data.output).substring(0, 600) : ''), 'error');
    } catch (e) {
        showToast('Connection error', 'error');
    }
}

async function cmdCheckUpdates() {
    showToast('Checking for updates...', 'info');
    try {
        const res = await fetch('/api/update/check');
        const data = await res.json().catch(function () { return null; });
        if (!res.ok || !data || data.status === 'error') {
            if (!isAuthOrCsrfFailure(res, data)) showToast((data && data.message) || 'Update check failed', 'error');
            return;
        }
        if (data.update_available) {
            showToast('Update available: v' + data.latest_version, 'success');
            window.location.href = '/updates';
        } else {
            showToast('Already up to date', 'success');
        }
    } catch (e) {
        showToast('Connection error', 'error');
    }
}

async function cmdTestPush() {
    let endpoint = null;
    try {
        if ('serviceWorker' in navigator && 'PushManager' in window) {
            const reg = await Promise.race([
                navigator.serviceWorker.ready,
                new Promise(function (_, reject) { setTimeout(function () { reject(new Error('timeout')); }, 3000); }),
            ]);
            const sub = await reg.pushManager.getSubscription();
            if (sub) endpoint = sub.endpoint;
        }
    } catch (e) { /* no service worker / push */ }
    if (!endpoint) {
        showToast('Push is not enabled on this device. Enable it on the Notifications page.', 'warning', {
            action: { label: 'Open', onClick: function () { location.href = '/notifications'; } },
        });
        return;
    }
    await apiCall('/api/push/test', 'POST', { endpoint: endpoint });
}

const cmdPages = (function buildCmdPages() {
    const list = [
        { label: 'Dashboard', url: '/', keywords: 'home overview stats' },
        { label: 'Websites', url: '/websites', keywords: 'sites domains nginx caddy' },
        { label: 'Uptime', url: '/uptime', keywords: 'monitor status check' },
    ];
    if (VPS.hasPm2) list.push({ label: 'PM2 Processes', url: '/pm2', keywords: 'node process manager' });
    list.push(
        { label: WS_NAME + ' Logs', url: '/web-logs', keywords: 'error access log nginx caddy' },
        { label: WS_NAME + ' Config', url: '/web-config', keywords: 'configuration edit site caddyfile' },
        { label: 'SSL Certificates', url: '/ssl', keywords: 'https lets encrypt renew caddy auto' },
        { label: 'DNS Records', url: '/dns', keywords: 'domain lookup' },
        { label: 'Services', url: '/services', keywords: 'systemd systemctl restart' },
        { label: 'Processes', url: '/processes', keywords: 'top kill pid cpu memory' },
        { label: 'Network', url: '/network', keywords: 'interfaces ports connections' }
    );
    if (VPS.hasMysql) list.push({ label: 'Databases', url: '/databases', keywords: 'mariadb mysql phpmyadmin' });
    if (VPS.hasPhp) list.push({ label: 'PHP', url: '/php', keywords: 'fpm version restart' });
    list.push(
        { label: 'Cronjobs', url: '/cronjobs', keywords: 'cron schedule timer' },
        { label: 'Disk Usage', url: '/disk', keywords: 'space storage' },
        { label: 'Files', url: '/files', keywords: 'browser upload download' },
        { label: 'Security Audit', url: '/security', keywords: 'hardening score checks' },
        { label: 'SSH Logs', url: '/ssh-logs', keywords: 'ssh auth brute force login failed ban' },
        { label: 'Firewall', url: '/firewall', keywords: 'ufw fail2ban security ban' },
        { label: 'Backup', url: '/backup', keywords: 'restore nas' },
        { label: 'Updates', url: '/updates', keywords: 'packages security upgrade' },
        { label: 'Terminal', url: '/terminal', keywords: 'ssh command shell' },
        { label: 'Notifications', url: '/notifications', keywords: 'push alerts subscribe' },
        { label: 'Audit Log', url: '/audit', keywords: 'history actions log' },
        { label: 'Settings', url: '/settings', keywords: 'config password 2fa thresholds' }
    );

    // Actions
    list.push(
        {
            label: VPS.webServer === 'caddy' ? 'Reload Caddy' : 'Renew Due SSL Certificates', type: 'action',
            keywords: 'certificate https lets encrypt renew caddy all',
            action: function () {
                showConfirm(VPS.webServer === 'caddy' ? 'Reload Caddy' : 'SSL Renewal',
                    VPS.webServer === 'caddy' ? 'Reload Caddy to trigger certificate check?'
                        : 'Run certbot renew? Only certificates that are due for renewal (30 days or less left) are renewed.',
                    function () {
                        apiCall('/ssl/renew', 'POST', {}, VPS.webServer === 'caddy' ? {} : { quietSuccess: true }).then(function (data) {
                            if (data && VPS.webServer !== 'caddy') showToast('Renewal check finished (only due certificates were renewed)', 'success');
                        });
                    });
            },
        },
        { label: 'Validate ' + WS_NAME + ' Config', type: 'action', keywords: 'test nginx caddy configuration check validate', action: cmdValidateConfig },
        { label: 'Check for Updates', type: 'action', keywords: 'upgrade version new release', action: cmdCheckUpdates },
        {
            label: 'Restart ' + WS_NAME, type: 'action', keywords: 'reload web server nginx caddy',
            action: function () {
                showConfirm('Restart ' + WS_NAME, 'Restart the ' + WS_NAME + ' web server?',
                    function () { apiCall('/services/restart/' + WS_UNIT, 'POST'); });
            },
        }
    );
    if (VPS.hasPhp) {
        // The FPM unit name depends on the installed version(s); the PHP page lists them.
        list.push({ label: 'Manage PHP-FPM (restart per version)', type: 'action', keywords: 'php fpm reload restart', action: function () { location.href = '/php'; } });
    }
    if (VPS.hasMysql) {
        list.push({
            label: 'Restart MariaDB', type: 'action', keywords: 'mysql database reload',
            action: function () {
                showConfirm('Restart MariaDB', 'Restart the MariaDB database server?',
                    function () { apiCall('/services/restart/mariadb', 'POST'); });
            },
        });
    }
    list.push(
        {
            label: 'Clear Audit Log', type: 'action', danger: true, keywords: 'delete history wipe',
            action: function () {
                showConfirm('Clear Audit Log', 'Delete all audit log entries?', function () { apiCall('/api/audit/clear', 'POST'); });
            },
        },
        { label: 'Test Push Notification', type: 'action', keywords: 'notify alert test', action: cmdTestPush },
        { label: 'Detect Services', type: 'action', keywords: 'discover scan systemd', action: function () { location.href = '/settings'; } },
        { label: 'Clear Swap…', type: 'action', keywords: 'swap memory swapoff swapon', action: confirmClearSwap },
        { label: 'Switch Theme (Dark / Light)', type: 'action', keywords: 'theme dark light mode appearance colour color', action: toggleTheme },
        { label: 'Theme: Follow System', type: 'action', keywords: 'theme auto system os appearance', action: function () { setThemePreference(null); } },
        { label: 'Reboot Server…', type: 'action', danger: true, keywords: 'restart shutdown power reboot', action: confirmReboot },
        { label: 'Logout', type: 'action', keywords: 'sign out exit session', action: doLogout }
    );
    return list;
})();

let cmdSelectedIdx = 0;
let cmdFiltered = [];

function openCmdPalette() {
    closeServerMenu();
    closeNotifDropdown();
    const overlay = document.getElementById('cmdPalette');
    overlay.classList.add('active');
    const input = document.getElementById('cmdInput');
    input.value = '';
    input.focus();
    cmdSelectedIdx = 0;
    filterCmd('');
}

function isPaletteOpen() {
    const p = document.getElementById('cmdPalette');
    return !!(p && p.classList.contains('active'));
}

function closeCmdPalette() {
    document.getElementById('cmdPalette').classList.remove('active');
}

function filterCmd(query) {
    const q = query.toLowerCase().trim();
    cmdFiltered = q ? cmdPages.filter(function (p) {
        return p.label.toLowerCase().indexOf(q) !== -1 || p.keywords.toLowerCase().indexOf(q) !== -1;
    }) : cmdPages;
    cmdSelectedIdx = 0;
    renderCmdResults();
}

function renderCmdResults() {
    const container = document.getElementById('cmdResults');
    if (!cmdFiltered.length) {
        container.innerHTML = '<div class="empty-state" style="padding:20px">No matches</div>';
        return;
    }
    container.innerHTML = cmdFiltered.map(function (p, i) {
        const cls = 'cmd-result-item' + (i === cmdSelectedIdx ? ' selected' : '') + (p.danger ? ' is-danger' : '');
        const type = p.type === 'action'
            ? '<span class="cmd-type is-action">Action</span>'
            : '<span class="cmd-type">Page</span>';
        return '<div class="' + cls + '" role="option" id="cmd-opt-' + i + '" aria-selected="' + (i === cmdSelectedIdx) + '" data-idx="' + i + '">' +
            '<span class="cmd-label">' + escHtml(p.label) + '</span>' + type + '</div>';
    }).join('');
    const input = document.getElementById('cmdInput');
    input.setAttribute('aria-activedescendant', 'cmd-opt-' + cmdSelectedIdx);
    const sel = container.querySelector('.selected');
    if (sel && sel.scrollIntoView) sel.scrollIntoView({ block: 'nearest' });
}

function navigateCmd(idx) {
    const item = cmdFiltered[idx];
    if (!item) return;
    closeCmdPalette();
    // Run the action in a later task: the Enter keydown that chose it must be
    // completely finished before an action opens a confirm dialog, or that same
    // keydown would reach the dialog's Enter handler and confirm it at once.
    if (item.action) setTimeout(item.action, 0);
    else if (item.url) window.location.href = item.url;
}

/* ------------------------------------------------------------------------ *
 * Navigation progress bar (internal link clicks + form submits)
 * ------------------------------------------------------------------------ */
let _navProgressTimer = null;

function startNavProgress() {
    const bar = document.getElementById('navProgress');
    if (!bar) return;
    bar.classList.remove('done');
    void bar.offsetWidth; // restart the transition
    bar.classList.add('active');
    // Safety net: if we are still on this page long after the click, the
    // navigation did not happen (cancelled "leave page?" prompt, a download,
    // a handler that stopped it) - don't leave the bar running forever.
    clearTimeout(_navProgressTimer);
    _navProgressTimer = setTimeout(stopNavProgress, 15000);
}

function stopNavProgress() {
    clearTimeout(_navProgressTimer);
    const bar = document.getElementById('navProgress');
    if (!bar || !bar.classList.contains('active')) return;
    bar.classList.remove('active');
    bar.classList.add('done');
    setTimeout(function () { bar.classList.remove('done'); }, 500);
}

function isInternalNavigation(a, e) {
    if (!a || e.defaultPrevented || e.button !== 0) return false;
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return false;
    if (a.target && a.target !== '_self') return false;
    if (a.hasAttribute('download')) return false;
    const href = a.getAttribute('href');
    if (!href || href.charAt(0) === '#' || /^(javascript|mailto|tel):/i.test(href)) return false;
    let url;
    try { url = new URL(a.href, location.href); } catch (err) { return false; }
    if (url.origin !== location.origin) return false;
    // Same page, only the hash differs
    if (url.pathname === location.pathname && url.search === location.search && url.hash) return false;
    // Downloads served by the app
    if (/\/(download|export)\b/i.test(url.pathname)) return false;
    return true;
}

/* ------------------------------------------------------------------------ *
 * Wiring (the DOM above this script is already parsed)
 * ------------------------------------------------------------------------ */
(function wireUp() {
    initSidebarGroups();

    // Theme: sync the toggle label; follow the OS while no explicit choice is stored.
    applyTheme(currentTheme());
    if (window.matchMedia) {
        const mq = window.matchMedia('(prefers-color-scheme: light)');
        const onSystemChange = function () { if (!storedTheme()) applyTheme(systemTheme()); };
        if (mq.addEventListener) mq.addEventListener('change', onSystemChange);
        else if (mq.addListener) mq.addListener(onSystemChange);
    }

    // Shortcut hints: ⌘K on Apple platforms, Ctrl K elsewhere.
    const isMac = /Mac|iPhone|iPad|iPod/.test(navigator.platform || navigator.userAgent || '');
    document.querySelectorAll('kbd.kbd-shortcut[data-shortcut]').forEach(function (k) {
        k.textContent = (isMac ? '\u2318' : 'Ctrl ') + k.dataset.shortcut.toUpperCase();
    });

    const logModal = document.getElementById('logModal');
    if (logModal) {
        onBackdropClick(logModal, closeLogModal);
    }
    const confirmOverlay = document.getElementById('confirmOverlay');
    if (confirmOverlay) {
        onBackdropClick(confirmOverlay, closeConfirm);
    }

    const cmdInput = document.getElementById('cmdInput');
    if (cmdInput) {
        cmdInput.addEventListener('input', function () { filterCmd(this.value); });
        cmdInput.addEventListener('keydown', function (e) {
            if (e.key === 'ArrowDown') {
                e.preventDefault();
                cmdSelectedIdx = Math.min(cmdSelectedIdx + 1, cmdFiltered.length - 1);
                renderCmdResults();
            } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                cmdSelectedIdx = Math.max(cmdSelectedIdx - 1, 0);
                renderCmdResults();
            } else if (e.key === 'Enter') {
                e.preventDefault();
                navigateCmd(cmdSelectedIdx);
            }
        });
    }
    const cmdResults = document.getElementById('cmdResults');
    if (cmdResults) {
        cmdResults.addEventListener('click', function (e) {
            const opt = e.target.closest('.cmd-result-item');
            if (opt) navigateCmd(parseInt(opt.dataset.idx, 10));
        });
        cmdResults.addEventListener('mousemove', function (e) {
            const opt = e.target.closest('.cmd-result-item');
            if (!opt) return;
            const idx = parseInt(opt.dataset.idx, 10);
            if (idx !== cmdSelectedIdx) {
                cmdSelectedIdx = idx;
                renderCmdResults();
            }
        });
    }
    const cmdPalette = document.getElementById('cmdPalette');
    if (cmdPalette) {
        onBackdropClick(cmdPalette, closeCmdPalette);
    }

    // Close popovers when clicking elsewhere
    document.addEventListener('click', function (e) {
        if (!e.target.closest('.notif-wrap')) closeNotifDropdown();
        if (!e.target.closest('.menu-wrap')) closeServerMenu();
    });

    // Keyboard handling
    document.addEventListener('keydown', function (e) {
        const t = e.target;
        const inPalette = !!(t && t.closest && t.closest('#cmdPalette'));
        if (isConfirmOpen()) {
            if (e.key === 'Escape') {
                e.preventDefault();
                closeConfirm();
                return;
            }
            if (e.key === 'Enter') {
                // Enter on the Cancel button cancels (native click); anywhere else confirms.
                if (t && t.closest && t.closest('#confirmOverlay') && t.tagName === 'BUTTON' && t.id !== 'confirmBtn') return;
                // Only a fresh key press confirms: not the keydown that opened
                // the dialog (already handled by e.g. the palette input), not
                // auto-repeat of a held key. preventDefault also stops an ignored
                // Enter from natively clicking the focused Confirm button.
                const handledElsewhere = e.defaultPrevented;
                e.preventDefault();
                if (handledElsewhere || !_confirmArmed || e.repeat || inPalette) return;
                executeConfirm();
                return;
            }
            if (e.key === 'Tab') {
                // Keep focus inside the dialog
                const focusables = Array.prototype.slice.call(document.querySelectorAll('#confirmOverlay button'));
                if (focusables.length) {
                    const i = focusables.indexOf(document.activeElement);
                    e.preventDefault();
                    const next = e.shiftKey ? (i <= 0 ? focusables.length - 1 : i - 1) : (i + 1) % focusables.length;
                    focusables[next].focus();
                }
                return;
            }
        }
        if (e.key === 'Escape') {
            if (isPaletteOpen()) {
                e.preventDefault();  // handled: a dialog underneath stays open
                closeCmdPalette();
                return;
            }
            const menu = document.getElementById('serverMenu');
            if (menu && !menu.hidden) {
                closeServerMenu();
                const btn = document.getElementById('serverMenuBtn');
                if (btn) btn.focus();
                return;
            }
            closeLogModal();
            closeNotifDropdown();
            closeSidebar();
        }
        if ((e.ctrlKey || e.metaKey) && (e.key === 'k' || e.key === 'K')) {
            e.preventDefault();
            // Not on top of an open confirm dialog (it would steal focus and
            // leave the dialog waiting for a stray Enter).
            if (isConfirmOpen() || e.repeat) return;
            openCmdPalette();
        }
    });

    // Arrow-key navigation inside the server menu
    const serverMenu = document.getElementById('serverMenu');
    if (serverMenu) {
        serverMenu.addEventListener('keydown', function (e) {
            if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
            e.preventDefault();
            const items = Array.prototype.slice.call(serverMenu.querySelectorAll('.menu-item'));
            const i = items.indexOf(document.activeElement);
            const next = e.key === 'ArrowDown' ? (i + 1) % items.length : (i <= 0 ? items.length - 1 : i - 1);
            items[next].focus();
        });
    }

    // Navigation progress
    document.addEventListener('click', function (e) {
        const a = e.target.closest ? e.target.closest('a[href]') : null;
        if (a && isInternalNavigation(a, e)) {
            closeSidebar();
            startNavProgress();
        }
    });
    document.addEventListener('submit', function (e) {
        const form = e.target;
        if (e.defaultPrevented || !form || (form.target && form.target !== '_self')) return;
        startNavProgress();
    });
    window.addEventListener('pageshow', stopNavProgress);
    // Pages with unsaved changes (config editors) ask "leave this page?" in a
    // beforeunload handler. Our listener is added after theirs (on load) so it
    // runs last: when a prompt is going to be shown and the user cancels it,
    // script execution resumes on this page and the timer below hides the bar.
    // (If the user leaves, the page unloads before the timer can matter.)
    window.addEventListener('load', function () {
        window.addEventListener('beforeunload', function (e) {
            const prompting = e.defaultPrevented || (typeof e.returnValue === 'string' && e.returnValue !== '');
            if (prompting) setTimeout(stopNavProgress, 200);
        });
    });
    window.addEventListener('pagehide', function () { setTimeout(stopNavProgress, 0); });

    // Badge: cheap unread count on load, refreshed when the tab regains focus.
    updateNotifBadge();
    let lastBadgeRefresh = Date.now();
    document.addEventListener('visibilitychange', function () {
        if (!document.hidden && Date.now() - lastBadgeRefresh > 60000) {
            lastBadgeRefresh = Date.now();
            updateNotifBadge();
        }
    });
})();

/* ------------------------------------------------------------------------ *
 * Collapsible sections (<details class="card card-collapsible"> and
 * <details class="collapsible-group">).
 *  - details[data-persist="key"] remembers its open/closed state per browser
 *  - a section opens by itself when it holds an invalid form field (native
 *    validation on submit) or when the URL hash points inside it
 * Collapsed sections stay in the DOM, so forms and scripts keep working.
 * openSection(el) opens every <details> around el; page scripts use it to
 * reveal a field that failed server-side validation.
 * ------------------------------------------------------------------------ */
const COLLAPSE_PREFIX = 'vpsm-section:';

function openSection(el) {
    let d = el && el.closest ? el.closest('details') : null;
    while (d) {
        if (!d.open) {
            d._autoOpened = true;
            d.open = true;
        }
        d = d.parentElement ? d.parentElement.closest('details') : null;
    }
}

(function initCollapsibleSections() {
    document.querySelectorAll('details[data-persist]').forEach(function (d) {
        const key = COLLAPSE_PREFIX + d.dataset.persist;
        let saved = null;
        try { saved = localStorage.getItem(key); } catch (e) { /* storage blocked */ }
        if (saved === '1') d.open = true;
        else if (saved === '0') d.open = false;
        d.addEventListener('toggle', function () {
            // Opened for a validation error or a link: do not remember that.
            if (d._autoOpened) { d._autoOpened = false; return; }
            try { localStorage.setItem(key, d.open ? '1' : '0'); } catch (e) { /* storage blocked */ }
        });
    });

    // "invalid" does not bubble; capture it so the field is visible before
    // the browser tries to focus it and show its message.
    document.addEventListener('invalid', function (e) { openSection(e.target); }, true);

    function openHashTarget() {
        let target = null;
        try {
            target = location.hash.length > 1 ? document.getElementById(decodeURIComponent(location.hash.slice(1))) : null;
        } catch (e) { target = null; }
        if (!target) return;
        const hidden = !!target.closest('details:not([open])');
        if (target.tagName === 'DETAILS' && !target.open) {
            target._autoOpened = true;
            target.open = true;
        }
        openSection(target);
        if (hidden) target.scrollIntoView({ block: 'start' });
    }
    openHashTarget();
    window.addEventListener('hashchange', openHashTarget);
})();
