// Alerts page behavior; shared helpers are provided by base.js.
// Retain recorded findings when monitoring stops.
let alertsLoaded = false;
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
                <div style="font-size:13px;font-weight:600">${escapeHtml(a.alert_signature || '—')}</div>
                <div style="font-size:11px;color:var(--text-muted)">${escapeHtml(a.alert_category || '')}</div>
            </td>
            <td>
                <div style="font-weight:600">${escapeHtml(a.vendor || '—')}</div>
                <div style="font-size:11px;color:var(--text-muted)">${escapeHtml(a.product || '')} · ${escapeHtml(a.ip || '')}${a.asset_port != null ? ':' + escapeHtml(String(a.asset_port)) : ''}</div>
            </td>
            <td><span class="zone-${escapeHtml(a.zone)}">${escapeHtml(a.zone || '—')}</span></td>
            <td><span style="font-family:'Share Tech Mono',monospace;font-size:11px;color:var(--accent-orange)">${a.protocol || '—'}</span></td>
            <td><span style="font-family:'Share Tech Mono',monospace;font-size:11px">${a.src_ip || '—'}${a.src_port ? ':' + a.src_port : ''}</span></td>
            <td><span style="font-family:'Share Tech Mono',monospace;font-size:11px">${a.dst_ip || '—'}${a.dst_port ? ':' + a.dst_port : ''}</span></td>
            <td>
                ${
                  a.is_active_attack
                    ? '<span style="font-family:\'Share Tech Mono\',monospace;font-size:10px;color:var(--critical);background:rgba(255,51,85,0.15);border:1px solid rgba(255,51,85,0.4);padding:2px 8px;border-radius:2px">SIGNATURE MATCH</span>'
                    : '<span style="color:var(--text-muted);font-size:11px">—</span>'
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
setInterval(() => {
  if (!document.hidden) {
    loadAlertStats();
    loadAlerts();
  }
}, 15000);
