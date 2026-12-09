// Shared dashboard clock, scan controls and presentation helpers.
Chart.defaults.font.family = 'Segoe UI, Arial, sans-serif';
Chart.defaults.font.size = 16;
Chart.defaults.color = '#b7c9d8';

function escapeHtml(value) {
  return String(value ?? '').replace(
    /[&<>"']/g,
    (character) =>
      ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[character],
  );
}
// Live clock
function updateClock() {
  const now = new Date();
  document.getElementById('topbar-clock').textContent =
    new Intl.DateTimeFormat('en-GB', {
      timeZone: 'Asia/Karachi',
      dateStyle: 'medium',
      timeStyle: 'medium',
    }).format(now) + ' PKT';
}
updateClock();
setInterval(updateClock, 1000);

// ── Shared scan-state pub/sub + offline overlay (used by every page) ───
// A page can opt in to owning its own "coming back online" reveal (e.g.
// the Dashboard's power-up animation) by setting CaveOT._customPowerUp
// = true and calling CaveOT.hideOverlay() itself once ready. Every other
// page just gets the overlay hidden the instant scanning starts.
window.CaveOT = window.CaveOT || {};
window.CaveOT._customPowerUp = false;
(function () {
  let known = null;
  const listeners = [];
  window.CaveOT.onScanState = function (fn) {
    listeners.push(fn);
    if (known !== null) fn(known, false);
  };
  window.CaveOT.hideOverlay = function () {
    const overlay = document.getElementById('scan-offline-overlay');
    if (overlay) overlay.classList.remove('visible');
  };
  window.CaveOT._notifyScanState = function (running) {
    const changed = known !== null && known !== running;
    known = running;
    const overlay = document.getElementById('scan-offline-overlay');
    if (overlay) {
      if (!running) {
        overlay.classList.add('visible');
      } else if (!(changed && window.CaveOT._customPowerUp)) {
        overlay.classList.remove('visible');
      }
      // else: a custom-power-up page owns hiding the overlay
    }
    const dot = document.getElementById('sidebar-status-dot');
    const text = document.getElementById('sidebar-status-text');
    if (dot && text) {
      if (running) {
        dot.style.background = 'var(--accent-green)';
        dot.style.boxShadow = '0 0 8px var(--accent-green)';
        text.style.color = 'var(--accent-green)';
        text.textContent = 'LIVE MONITORING';
      } else {
        dot.style.background = 'var(--accent-red)';
        dot.style.boxShadow = '0 0 8px var(--accent-red)';
        text.style.color = 'var(--accent-red)';
        text.textContent = 'SCAN STOPPED — STORED RESULTS';
      }
    }
    listeners.forEach((fn) => fn(running, changed));
  };
})();

// ── Passive scan control (docker compose up/down) ──────────────────────
let scanBusy = false;

function renderScanState(running, transientLabel) {
  const btn = document.getElementById('scan-toggle-btn');
  const label = document.getElementById('scan-btn-label');
  if (!btn) return;
  btn.classList.remove('running', 'stopped');
  if (transientLabel) {
    label.textContent = transientLabel;
    return;
  }
  if (running) {
    btn.classList.add('running');
    label.textContent = 'PASSIVE SCAN — RUNNING (click to stop)';
  } else {
    btn.classList.add('stopped');
    label.textContent = 'PASSIVE SCAN — STOPPED (click to start)';
  }
  window.CaveOT._notifyScanState(running);
}

let scanStatusPending = false;
async function refreshScanStatus() {
  if (scanStatusPending) return null;
  scanStatusPending = true;
  try {
    const resp = await fetch('/api/scan/status');
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.message || data.error || 'Unable to read monitoring status');
    const btn = document.getElementById('scan-toggle-btn');
    scanBusy = !!data.busy;
    btn.disabled = scanBusy;
    window.CaveOT._notifyScanState(!!data.running);
    if (data.busy)
      renderScanState(
        data.running,
        data.state === 'STOPPING' ? 'STOPPING...' : 'BUILDING / STARTING...',
      );
    else if (data.error) renderScanState(data.running, 'FAILED — CLICK TO RETRY');
    else renderScanState(!!data.running);
    btn.title = data.error || data.message || '';
    const errorBox = document.getElementById('scan-control-error');
    errorBox.hidden = !data.error;
    errorBox.textContent = data.error ? 'Monitoring: ' + data.error : '';
    return data;
  } catch (e) {
    scanBusy = false;
    const btn = document.getElementById('scan-toggle-btn');
    btn.disabled = false;
    btn.title = e.message;
    renderScanState(false, 'STATUS UNKNOWN — RETRY');
    return null;
  } finally {
    scanStatusPending = false;
  }
}

async function toggleScan() {
  if (scanBusy) return;
  const btn = document.getElementById('scan-toggle-btn');
  scanBusy = true;
  btn.disabled = true;
  try {
    const statusResponse = await fetch('/api/scan/status');
    const status = await statusResponse.json();
    if (!statusResponse.ok) throw new Error('Unable to read monitoring status');
    if (status.busy) {
      await refreshScanStatus();
      return;
    }
    renderScanState(status.running, status.running ? 'STOPPING...' : 'BUILDING / STARTING...');
    const resp = await fetch(status.running ? '/api/scan/stop' : '/api/scan/start', {
      method: 'POST',
    });
    const data = await resp.json();
    if (!resp.ok || !data.success) throw new Error(data.message || 'Monitoring request failed');
    await refreshScanStatus();
  } catch (e) {
    scanBusy = false;
    btn.disabled = false;
    renderScanState(false, 'FAILED — CLICK TO RETRY');
    const errorBox = document.getElementById('scan-control-error');
    errorBox.hidden = false;
    errorBox.textContent = 'Monitoring: ' + e.message;
  }
}

refreshScanStatus();
setInterval(refreshScanStatus, 4000);

// Background refresh without flicker: every `ms`, re-fetch the page's API URLs
// and call render() only when a response differs from the previous poll, so
// unchanged pages are not redrawn (no spinners, replayed animations or closed
// dropdowns). `urls` may be a function when they depend on page controls.
// While the user is reading or editing, a redraw would close what they opened,
// so changes wait (unrecorded) and are drawn on the first poll after they finish.
(function () {
  let lastInteraction = 0;
  for (const type of ['pointerdown', 'keydown', 'wheel'])
    document.addEventListener(type, () => (lastInteraction = Date.now()), {
      capture: true,
      passive: true,
    });
  const pageChecks = [];
  // Pages add their own "busy" conditions (e.g. a zoomed graph).
  window.CaveOT.pauseRefreshWhile = (check) => pageChecks.push(check);
  window.CaveOT.userIsBusy = function () {
    if (Date.now() - lastInteraction < 10000) return true;
    if (document.querySelector('details[open]:not([hidden]), dialog[open]')) return true;
    const a = document.activeElement;
    const typing =
      a &&
      (a.isContentEditable ||
        a.tagName === 'TEXTAREA' ||
        a.tagName === 'SELECT' ||
        (a.tagName === 'INPUT' &&
          !['search', 'date', 'checkbox', 'radio', 'button', 'submit'].includes(a.type)));
    if (typing) return true;
    if (String(window.getSelection ? window.getSelection() : '').trim()) return true;
    for (const el of document.querySelectorAll('[data-pause-refresh]'))
      if (getComputedStyle(el).display !== 'none') return true;
    return pageChecks.some((check) => {
      try {
        return check();
      } catch (e) {
        return false;
      }
    });
  };
})();

window.CaveOT.pollWhenChanged = function (urls, render, ms = 15000) {
  let last = null;
  const snapshot = async () => {
    const list = typeof urls === 'function' ? urls() : urls;
    const bodies = await Promise.all(list.map((u) => fetch(u).then((r) => r.text())));
    return JSON.stringify([list, bodies]);
  };
  snapshot()
    .then((s) => (last = s))
    .catch(() => {});
  setInterval(async () => {
    if (document.hidden || window.CaveOT.userIsBusy()) return;
    try {
      const s = await snapshot();
      if (window.CaveOT.userIsBusy()) return; // user started interacting mid-fetch
      if (last !== null && s !== last) render();
      last = s;
    } catch (e) {
      /* keep showing the data already on screen */
    }
  }, ms);
};

// Chart.js global defaults for dark theme
Chart.defaults.color = '#b7c9d8';
Chart.defaults.borderColor = '#1a3a50';
Chart.defaults.font.family = 'Segoe UI, Arial, sans-serif';
Chart.defaults.font.size = 16;

// Risk color helper
function riskColor(score) {
  if (score >= 9) return '#ff3355';
  if (score >= 7) return '#ff8c00';
  if (score >= 4) return '#ffd700';
  return '#00ff88';
}

function tierColor(tier) {
  const map = { CRITICAL: '#ff3355', HIGH: '#ff8c00', MEDIUM: '#ffd700', LOW: '#00ff88' };
  return map[tier] || '#5a8a9f';
}

function tierBadge(tier) {
  return `<span class="tier-badge tier-${tier}">${tier}</span>`;
}

// Behavior-based flag — no CVE name attached, raised when a device's
// live traffic looks statistically unusual vs. its own learned baseline
// for at least 2 consecutive cycles (avoids flagging a single noisy blip).
function anomalyBadge(isAnomalous, score, reason) {
  if (!isAnomalous) return '';
  const pct = Math.round((score || 0) * 100);
  const reasonLine = reason
    ? `<div style="font-size:9px;color:#b968ff;opacity:0.8;margin-top:2px">${escapeHtml(reason)}</div>`
    : '';
  return `<span class="tier-badge badge-anomaly">ANOMALOUS ${pct}%</span>${reasonLine}`;
}

function riskBar(score) {
  const pct = Math.min(100, (score / 10) * 100);
  const color = riskColor(score);
  return `<div class="risk-bar-wrap">
        <div class="risk-bar"><div class="risk-bar-fill" style="width:${pct}%;background:${color}"></div></div>
        <span class="risk-val" style="color:${color}">${score ? score.toFixed(1) : '—'}</span>
    </div>`;
}
