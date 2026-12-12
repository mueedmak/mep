// Alerts page behavior; shared helpers are provided by base.js.
// Retain recorded findings when monitoring stops.
let alertsLoaded = false;
let alertRows = [];
const alertSort = { key: 'detected', desc: true };
loadAlertStats();
loadAlerts();
CaveOT.onScanState((running, changed) => {
  if (running && changed) {
    loadAlertStats();
    loadAlerts();
  }
});

async function loadAlertStats() {
  try {
    const r = await fetch('/api/summary');
    const d = await r.json();
    document.getElementById('as-total').textContent = d.total_alerts.toLocaleString();
    document.getElementById('as-attacks').textContent = d.active_attacks.toLocaleString();
    // Count distinct assets with at least one alert
    const ar = await fetch('/api/alerts');
    const alerts = await ar.json();
    const affectedAssets = d.affected_assets ?? countAlertAssets(alerts);
    document.getElementById('as-assets').textContent = affectedAssets;
  } catch (e) {
    console.error('Alert stats error:', e);
  }
}

function countAlertAssets(alerts) {
  return new Set(
    alerts
      .map((a) =>
        a.asset_id != null
          ? `asset:${a.asset_id}`
          : a.asset_port != null
            ? `${a.ip}:${a.asset_port}`
            : null,
      )
      .filter(Boolean),
  ).size;
}

function refreshAlerts() {
  alertsLoaded = true; // keep flag set, just reload data
  loadAlerts();
  loadAlertStats();
}

async function loadAlerts() {
  document.getElementById('alerts-loading').style.display = 'block';
  document.getElementById('alerts-content').style.display = 'none';

  const r = await fetch('/api/alerts');
  const data = await r.json();

  document.getElementById('alerts-loading').style.display = 'none';
  document.getElementById('alerts-content').style.display = 'block';

  alertRows = Array.isArray(data) ? data : [];
  renderAlerts();
}

// ── Sorting ──────────────────────────────────────────────────────────
// Suricata priority 1 is most severe, so a lower number sorts as higher severity.
const ALERT_SORT_KEYS = {
  detected: (a) => a.detected_at || '',
  severity: (a) => (a.severity == null ? '' : -a.severity),
  zone: (a) => a.zone || '',
  protocol: (a) => a.protocol || '',
};

function sortAlerts(rows) {
  const key = ALERT_SORT_KEYS[alertSort.key];
  return [...rows].sort((x, y) => {
    const a = key(x),
      b = key(y);
    // Rows without a value (e.g. no protocol) stay at the bottom either way.
    if ((a === '') !== (b === '')) return a === '' ? 1 : -1;
    const cmp = typeof a === 'string' ? a.localeCompare(b) : a - b;
    if (cmp) return alertSort.desc ? -cmp : cmp;
    return (y.detected_at || '').localeCompare(x.detected_at || ''); // ties: newest first
  });
}

function setAlertSort(key, toggle = false) {
  if (toggle && alertSort.key === key) alertSort.desc = !alertSort.desc;
  else {
    alertSort.key = key;
    // Zone and protocol read A→Z; severity and time start with the highest/newest.
    alertSort.desc = key === 'detected' || key === 'severity';
  }
  renderAlerts();
}

document.getElementById('al-sort').addEventListener('change', (e) => setAlertSort(e.target.value));
document.getElementById('al-dir').addEventListener('click', () => {
  alertSort.desc = !alertSort.desc;
  renderAlerts();
});
for (const th of document.querySelectorAll('.al-sortable'))
  th.addEventListener('click', () => setAlertSort(th.dataset.sort, true));

function renderAlerts() {
  document.getElementById('al-sort').value = alertSort.key;
  document.getElementById('al-dir').textContent = alertSort.desc ? '▼' : '▲';
  for (const th of document.querySelectorAll('.al-sortable'))
    th.setAttribute(
      'aria-sort',
      th.dataset.sort === alertSort.key ? (alertSort.desc ? 'descending' : 'ascending') : 'none',
    );

  const data = sortAlerts(alertRows);
  if (!data.length) {
    document.getElementById('alerts-empty').style.display = 'block';
    document.getElementById('alerts-table-wrap').style.display = 'none';
    return;
  }

  document.getElementById('alerts-empty').style.display = 'none';
  document.getElementById('alerts-table-wrap').style.display = 'block';

  const severityLabel = (s) => {
    const map = { 1: 'CRITICAL', 2: 'HIGH', 3: 'MEDIUM', 4: 'LOW', 5: 'INFO' };
    const col = {
      1: 'var(--critical)',
      2: 'var(--high)',
      3: 'var(--medium)',
      4: 'var(--low)',
      5: 'var(--text-muted)',
    };
    const label = map[s] || `SEV ${s}`;
    const color = col[s] || 'var(--text-muted)';
    return `<span class="tier-badge" style="background:rgba(0,0,0,0.2);color:${color};border-color:${color}">${label}</span>`;
  };

  const tbody = document.getElementById('alerts-tbody');
  tbody.innerHTML = data
    .map(
      (a) => `
        <tr>
            <td>${severityLabel(a.severity)}</td>
            <td>
                <button class="al-sig" type="button" onclick="openAlertDetail(${alertRows.indexOf(a)})" title="Show signature details">${escapeHtml(a.alert_signature || '—')}</button>
                <div style="font-size:11px;color:var(--text-muted)">${escapeHtml(a.alert_category || '')}</div>
            </td>
            <td>${deviceCell(a, `${a.ip || ''}${a.asset_port != null ? ':' + a.asset_port : ''}`)}</td>
            <td><span class="zone-${escapeHtml(a.zone)}">${escapeHtml(a.zone || '—')}</span></td>
            <td><span style="font-family:'Share Tech Mono',monospace;font-size:11px;color:var(--accent-orange)">${a.protocol || '—'}</span></td>
            <td><span style="font-family:'Share Tech Mono',monospace;font-size:11px">${a.src_ip || '—'}${a.src_port ? ':' + a.src_port : ''}</span></td>
            <td><span style="font-family:'Share Tech Mono',monospace;font-size:11px">${a.dst_ip || '—'}${a.dst_port ? ':' + a.dst_port : ''}</span></td>
            <td>
                ${
                  a.is_active_attack
                    ? '<span style="font-family:\'Share Tech Mono\',monospace;font-size:10px;color:var(--critical);background:rgba(255,51,85,0.15);border:1px solid rgba(255,51,85,0.4);padding:2px 8px;border-radius:2px">SIGNATURE MATCH</span>'
                    : `<span style="color:var(--text-muted);font-size:11px">${escapeHtml(signatureNote(a))}</span>`
                }
            </td>
            <td><span style="font-family:'Share Tech Mono',monospace">${a.alert_count ?? 0}</span></td>
            <td style="font-family:'Share Tech Mono',monospace;font-size:10px;color:var(--text-muted);white-space:nowrap">
                ${a.detected_at ? a.detected_at.substring(0, 16) : '—'}
            </td>
        </tr>
    `,
    )
    .join('');
}
// SIGNATURE MATCH = Suricata priority-1 rule seen in the current alert window (sync_db.py).
// Other rows: earlier/lower-priority Suricata matches, or plant policy/inventory checks.
const ALERT_SOURCE_LABELS = {
  'IDS Alert': 'Suricata rule',
  POLICY: 'Policy check',
  INVENTORY: 'Inventory check',
};
function signatureNote(a) {
  const c = a.alert_category || 'IDS Alert';
  return ALERT_SOURCE_LABELS[c] || c.charAt(0).toUpperCase() + c.slice(1).toLowerCase();
}

// ── Signature details popup ──────────────────────────────────────────
let ruleCatalog = null;
const isIdsAlert = (a) => (a.alert_category || 'IDS Alert') === 'IDS Alert';
// Some stored policy sources were saved with a mis-decoded "§".
const cleanText = (t) => String(t ?? '').replace(/Â§/g, '§');

async function loadRuleCatalog() {
  try {
    const r = await fetch('/api/alerts/rules');
    if (r.ok) ruleCatalog = await r.json();
  } catch (e) {
    /* the popup says the rule text is unavailable */
  }
}

const detailRows = (pairs) =>
  `<table>${pairs
    .filter(([, v]) => v !== null && v !== undefined && v !== '')
    .map(([k, v]) => `<tr><td>${escapeHtml(k)}</td><td>${v}</td></tr>`)
    .join('')}</table>`;
const detailList = (items) =>
  `<ul>${items.map((i) => `<li>${escapeHtml(cleanText(i))}</li>`).join('')}</ul>`;

function alertFacts(a) {
  const endpoint = `${a.ip || '—'}${a.asset_port != null ? ':' + a.asset_port : ''}`;
  return `<h4>This alert</h4>${detailRows([
    ['Asset', escapeHtml(deviceLabel(a))],
    ['Endpoint', escapeHtml(endpoint)],
    ['Zone', escapeHtml(a.zone || '—')],
    ['Protocol', escapeHtml(a.protocol || '—')],
    isIdsAlert(a)
      ? ['Traffic', escapeHtml(`${a.src_ip || '?'} → ${a.dst_ip || '?'}${a.dst_port ? ':' + a.dst_port : ''}`)]
      : ['Traffic', ''],
    ['Count (last 5 min)', escapeHtml(a.alert_count ?? 0)],
    ['Last detected', escapeHtml(a.detected_at || '—')],
  ])}`;
}

/** "Standards basis" section: the official documents this custom rule group is justified against. */
function standardsBasis(rule) {
  const basis = rule.basis;
  if (!basis || !basis.documents?.length) return '';
  const rows = basis.documents.map((d) => [
    escapeHtml(d.name),
    `<a href="${escapeHtml(d.url)}" target="_blank" rel="noopener" style="color:var(--accent-cyan)">${escapeHtml(d.clause)}</a>` +
      `<div style="font-size:11px;color:var(--text-muted)">${escapeHtml(d.use)}</div>`,
  ]);
  return `
    <h4>Standards basis — ${escapeHtml(basis.group)}</h4>${detailRows(rows)}
    <p class="ad-note">Custom CAVE-OT rule written for this testbed, not an official ruleset. The standards require OT traffic monitoring; they do not prescribe these ports, priorities or thresholds.</p>`;
}

function suricataDetail(a) {
  const rule = ruleCatalog?.[a.alert_signature];
  if (!rule)
    return `${alertFacts(a)}<p class="ad-note">The rule text for this message was not found, so its conditions cannot be shown.</p>`;
  const refs = rule.references
    .map((u) => {
      const href = /^https?:\/\//.test(u) ? u : 'https://' + u;
      return `<a href="${escapeHtml(href)}" target="_blank" rel="noopener" style="color:var(--accent-cyan)">${escapeHtml(u)}</a>`;
    })
    .join('<br>');
  const changed =
    a.severity != null && a.severity !== rule.priority
      ? `<p class="ad-note">Recorded at priority ${escapeHtml(a.severity)}; the rule text now gives priority ${escapeHtml(rule.priority)}${rule.priority_explicit ? '' : ' (Suricata default)'}. The rule was changed after this alert was recorded.</p>`
      : '';
  return `
    <h4>What this rule detects</h4>${detailList(rule.conditions)}
    ${standardsBasis(rule)}
    ${rule.notes.length ? `<h4>Why the rule exists</h4>${detailList(rule.notes)}` : ''}
    ${alertFacts(a)}
    <h4>Rule</h4>${detailRows([
      ['SID / revision', escapeHtml(`${rule.sid} / ${rule.rev}`)],
      ['Priority', escapeHtml(`${rule.priority} — ${rule.priority_meaning}`)],
      [
        'Status',
        escapeHtml(
          rule.status === 'ACTIVE'
            ? 'Active (loaded by Suricata)'
            : `Retired${rule.rule_set ? ' — ' + rule.rule_set : ''}`,
        ),
      ],
      ['Reference', refs],
    ])}
    ${changed}
    <h4>Rule text</h4><pre>${escapeHtml(rule.rule)}</pre>
    <p class="ad-note">A match means observed traffic fit this rule; it does not prove an attack. All simulated devices share 127.0.0.1, so the sender cannot be identified.</p>`;
}

async function checkDetail(a) {
  let asset = null;
  try {
    const r = await fetch('/api/policy/assets');
    const assets = await r.json();
    asset = Array.isArray(assets) ? assets.find((x) => x.id === a.asset_id) : null;
  } catch (e) {
    /* show the alert row alone */
  }
  if (a.alert_category === 'INVENTORY')
    return `
      <h4>What this check means</h4>${detailList([
        'The asset has not been approved in the plant inventory.',
        'Approval is recorded on the Evidence review page; until then this check stays open.',
      ])}
      ${alertFacts(a)}
      ${asset ? detailRows([['Inventory status', escapeHtml(asset.inventory_status || '—')]]) : ''}
      <p class="ad-note"><a href="/evidence" style="color:var(--accent-cyan)">Open Evidence review →</a></p>`;
  const name = (a.alert_signature || '').replace(/^Policy:\s*/, '');
  const check = (asset?.key_factors?.checks || []).find((c) => c.rule_name === name);
  return `
    <h4>What this check found</h4>
    ${
      check
        ? detailRows([
            ['Rule', escapeHtml(check.rule_name)],
            ['Result', escapeHtml(check.status)],
            ['Policy basis', escapeHtml(cleanText(check.policy_source) || 'Plant policy')],
            ['Reason', escapeHtml(check.reason)],
            ['Recommended action', escapeHtml(check.action)],
          ])
        : '<p class="ad-note">The latest result for this rule was not found; re-evaluate the asset on the Policy page.</p>'
    }
    ${alertFacts(a)}
    <p class="ad-note">Policy checks compare stored asset evidence with plant rules, so they have no source or destination. <a href="/policy" style="color:var(--accent-cyan)">Open Policy compliance →</a></p>`;
}

async function openAlertDetail(index) {
  const a = alertRows[index];
  if (!a) return;
  const dialog = document.getElementById('alert-detail');
  document.getElementById('ad-title').textContent = a.alert_signature || 'Alert';
  document.getElementById('ad-sub').textContent = a.is_active_attack
    ? `${signatureNote(a)} · SIGNATURE MATCH`
    : signatureNote(a);
  const body = document.getElementById('ad-body');
  body.innerHTML = '<div class="text-center py-4"><div class="ot-spinner"></div></div>';
  if (!dialog.open) dialog.showModal();
  if (isIdsAlert(a)) {
    if (!ruleCatalog) await loadRuleCatalog();
    body.innerHTML = suricataDetail(a);
  } else body.innerHTML = await checkDetail(a);
}

function closeAlertDetail() {
  document.getElementById('alert-detail').close();
}
document.getElementById('alert-detail').addEventListener('click', (e) => {
  if (e.target.id === 'alert-detail') closeAlertDetail(); // click outside the popup
});

CaveOT.pollWhenChanged(['/api/summary', '/api/alerts'], () => {
  loadAlertStats();
  loadAlerts();
});
