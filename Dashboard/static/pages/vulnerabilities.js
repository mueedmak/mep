// Vulnerabilities page behavior; shared helpers are provided by base.js.
let allVulns = [];
let sortKey = 'risk_score';
let sortAsc = false;
let currentTier = '';

// Cards and table use the same response, including stored historical findings.
loadVulns();
CaveOT.onScanState((running, changed) => {
  if (changed) loadVulns();
});

function loadSummaryStats() {
  for (const tier of ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']) {
    document.getElementById('vs-' + tier.toLowerCase()).textContent = allVulns.filter(
      (v) => v.risk_tier === tier,
    ).length;
  }
  document.getElementById('applicability-counts').textContent = `${allVulns.length} CVE findings`;
}

async function loadVulns() {
  const loading = document.getElementById('vuln-loading');
  const wrap = document.getElementById('vuln-table-wrap');
  loading.style.display = 'block';
  try {
    const response = await fetch('/api/vulnerabilities?limit=1000');
    const data = await response.json();
    if (!response.ok || !Array.isArray(data))
      throw new Error(data.error || 'Unable to load CVE associations');
    allVulns = data;
    loadSummaryStats();
    applyVulnFilters();
    wrap.style.display = 'block';
  } catch (error) {
    document.getElementById('vuln-count').textContent =
      `Refresh failed: ${error.message}. Previously loaded findings retained.`;
  } finally {
    loading.style.display = 'none';
  }
}

function setTier(tier, button) {
  currentTier = tier;
  document.querySelectorAll('.filter-btn').forEach((b) => b.classList.remove('active'));
  button.classList.add('active');
  applyVulnFilters();
}
function searchVulns() {
  applyVulnFilters();
}
function sortBy(key) {
  if (sortKey === key) sortAsc = !sortAsc;
  else {
    sortKey = key;
    sortAsc = false;
  }
  applyVulnFilters();
}
function applyVulnFilters() {
  const query = document.getElementById('vuln-search').value.toLowerCase();
  // Date inputs give YYYY-MM-DD; discovered_at starts with the same format.
  const from = document.getElementById('vuln-date-from').value;
  const to = document.getElementById('vuln-date-to').value;
  const rows = allVulns.filter((v) => {
    const day = (v.discovered_at || '').substring(0, 10);
    return (
      (!currentTier || v.risk_tier === currentTier) &&
      (!from || (day && day >= from)) &&
      (!to || (day && day <= to)) &&
      [v.cve_id, v.vendor, v.product].some((text) => (text || '').toLowerCase().includes(query))
    );
  });
  const empty = sortKey === 'discovered_at' || sortKey === 'cve_id' ? '' : 0;
  rows.sort((a, b) => {
    const av =
        (sortKey === 'risk_score' ? (a.priority_total ?? a.risk_score) : a[sortKey]) ?? empty,
      bv = (sortKey === 'risk_score' ? (b.priority_total ?? b.risk_score) : b[sortKey]) ?? empty;
    const cmp = typeof av === 'string' ? av.localeCompare(String(bv)) : av - bv;
    return sortAsc ? cmp : -cmp;
  });
  renderVulns(rows);
}

// Project priority = CVSS x criticality factor + EPSS/KEV + recent IDS + confirmed anomaly,
// capped at 10 (contextual_risk.py / risk_policy.py). Shows each stored contribution.
function priorityBreakdown(v) {
  const e = v.risk_evidence || {};
  const c = e.contributions;
  const fmt = (x) => (typeof x === 'number' ? x.toFixed(2) : 'n/a');
  const severity =
    e.cvss_environmental != null
      ? `CVSS v3.1 Environmental ${e.cvss_environmental}`
      : `Reported CVSS ${v.cvss} (no full v3.1 vector)`;
  if (!c) return `<div>Stored before score breakdown was recorded.</div>`;
  return `
    <div>Severity basis: ${escapeHtml(severity)}</div>
    <div>Severity × asset criticality (${escapeHtml(v.criticality ?? 'n/a')}): +${fmt(c.base)}</div>
    <div>Exploit signals (EPSS${v.kev ? ' + KEV' : ''}): +${fmt(c.exploitation)}</div>
    <div>Recent IDS alerts: +${fmt(c.ids)}</div>
    <div>Confirmed traffic anomaly: +${fmt(c.confirmed_anomaly)}</div>
    <div>Total ${fmt(v.priority_total)} → shown ${escapeHtml(v.risk_score)} (capped at 10)</div>
    <div style="opacity:.75">Project-defined weights (${escapeHtml(e.policy_version || v.score_version || 'n/a')}), not a standard formula.</div>`;
}

function renderVulns(data) {
  document.getElementById('vuln-count').textContent =
    `Showing ${data.length} of ${allVulns.length} loaded CVE associations`;
  const tbody = document.getElementById('vuln-tbody');
  if (!data.length) {
    tbody.innerHTML = `<tr><td colspan="10" class="text-center py-5" style="color:var(--text-muted);font-family:'Share Tech Mono',monospace;font-size:12px">NO VULNERABILITIES FOUND</td></tr>`;
    return;
  }
  tbody.innerHTML = data
    .map(
      (v) => `
        <tr>
            <td>
                <a href="https://nvd.nist.gov/vuln/detail/${escapeHtml(v.cve_id)}" target="_blank"
                   style="font-family:'Share Tech Mono',monospace;font-size:12px;color:var(--accent-cyan);text-decoration:none"
                   onmouseover="this.style.textDecoration='underline'"
                   onmouseout="this.style.textDecoration='none'">
                    ${escapeHtml(v.cve_id)}
                </a>
                ${v.kev ? `<span style="margin-left:6px;font-family:'Share Tech Mono',monospace;font-size:9px;font-weight:700;color:var(--accent-red);background:rgba(255,51,85,0.15);border:1px solid rgba(255,51,85,0.4);border-radius:2px;padding:2px 5px" title="CISA Known Exploited Vulnerabilities catalog — actively being exploited in the wild">KEV</span>` : ''}
            </td>
            <td>
                <div style="font-weight:600;font-size:13px">${escapeHtml(v.vendor)}</div>
                <div style="font-size:11px;color:var(--text-muted)">${escapeHtml(v.product)} · ${escapeHtml(v.ip)}:${v.port}</div>
            </td>
            <td><span class="zone-${escapeHtml(v.zone)}">${escapeHtml(v.zone)}</span></td>
            <td>
                <span style="font-family:'Share Tech Mono',monospace;font-size:13px;font-weight:600;color:${riskColor(v.cvss)}">${v.cvss}</span>
            </td>
            <td>
                <div style="font-family:'Share Tech Mono',monospace;font-size:12px">${(v.epss * 100).toFixed(2)}%</div>
                <div style="font-size:10px;color:var(--text-muted)">exploit prob</div>
            </td>
            <td style="min-width:140px">${riskBar(v.risk_score)}
                <details style="font-size:11px;color:var(--text-muted)">
                    <summary>Priority evidence</summary>
                    ${priorityBreakdown(v)}
                </details>
            </td>
            <td>${tierBadge(v.risk_tier)}</td><td style="min-width:220px;max-width:360px">
                <details style="margin-top:5px;font-size:11px;color:var(--text-muted)">
                    <summary style="cursor:pointer;color:var(--accent-cyan)">Product &amp; firmware evidence</summary>
                    <div style="margin-top:6px;white-space:normal;line-height:1.5">${escapeHtml(v.applicability_evidence || 'Applicability evidence is unavailable; verification required.')}</div>
                </details>
            </td>
            <td>
                <span style="font-family:'Share Tech Mono',monospace;font-size:10px">
                    <span style="color:var(--accent-red)">C</span>
                    <span style="color:var(--text-muted)">:</span>
                    <span>${v.c_impact ?? 'Unknown'}</span>
                    <span style="color:var(--accent-orange);margin-left:4px">I</span>
                    <span style="color:var(--text-muted)">:</span>
                    <span>${v.i_impact ?? 'Unknown'}</span>
                    <span style="color:var(--accent-yellow);margin-left:4px">A</span>
                    <span style="color:var(--text-muted)">:</span>
                    <span>${v.a_impact ?? 'Unknown'}</span>
                </span>
            </td>
            <td style="font-family:'Share Tech Mono',monospace;font-size:10px;color:var(--text-muted);white-space:nowrap">
                ${v.discovered_at ? v.discovered_at.substring(0, 10) : '—'}
            </td>
        </tr>
    `,
    )
    .join('');
}
CaveOT.pollWhenChanged(['/api/vulnerabilities?limit=1000'], loadVulns);
