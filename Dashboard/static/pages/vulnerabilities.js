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
  const confirmed = allVulns.filter((v) => v.applicability === 'CONFIRMED').length;
  const potential = allVulns.filter((v) => v.applicability === 'POTENTIAL').length;
  document.getElementById('applicability-counts').textContent =
    `${confirmed} confirmed · ${potential} potential · ${allVulns.length - confirmed - potential} unresolved associations`;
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
  const rows = allVulns.filter(
    (v) =>
      (!currentTier || v.risk_tier === currentTier) &&
      [v.cve_id, v.vendor, v.product].some((text) => (text || '').toLowerCase().includes(query)),
  );
  rows.sort((a, b) => {
    const av = (sortKey === 'risk_score' ? (a.priority_total ?? a.risk_score) : a[sortKey]) ?? 0,
      bv = (sortKey === 'risk_score' ? (b.priority_total ?? b.risk_score) : b[sortKey]) ?? 0;
    const cmp = typeof av === 'string' ? av.localeCompare(bv) : av - bv;
    return sortAsc ? cmp : -cmp;
  });
  renderVulns(rows);
}

function renderVulns(data) {
  document.getElementById('vuln-count').textContent =
    `Showing ${data.length} of ${allVulns.length} loaded CVE associations`;
  const tbody = document.getElementById('vuln-tbody');
  if (!data.length) {
    tbody.innerHTML = `<tr><td colspan="11" class="text-center py-5" style="color:var(--text-muted);font-family:'Share Tech Mono',monospace;font-size:12px">NO VULNERABILITIES FOUND</td></tr>`;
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
                    <div>${escapeHtml(v.score_version || 'legacy')} · Custom priority</div>
                    <div>CVSS Environmental: ${escapeHtml(v.risk_evidence?.cvss_environmental ?? 'Unavailable')}</div>
                    <div>${escapeHtml(v.risk_evidence?.severity_basis || 'Historical score; evidence unavailable')}</div>
                    <div>Uncapped priority: ${escapeHtml(v.priority_total ?? 'Unavailable')}</div>
                </details>
            </td>
            <td>${tierBadge(v.risk_tier)}</td><td style="min-width:220px;max-width:360px">
                <div>${escapeHtml(v.applicability || 'UNKNOWN')}</div>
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
            <td>
                ${
                  v.applicability === 'CONFIRMED' &&
                  (v.risk_tier === 'CRITICAL' || v.risk_tier === 'HIGH')
                    ? `
                <a href="/remediation" style="font-family:'Share Tech Mono',monospace;font-size:10px;
                   padding:3px 8px;background:rgba(255,51,85,0.08);border:1px solid rgba(255,51,85,0.35);
                   color:var(--accent-red);border-radius:2px;text-decoration:none;white-space:nowrap"
                   title="Go to Remediation Advisor to generate a fix for this CVE">
                   REMEDIATE →
                </a>`
                    : ''
                }
            </td>
        </tr>
    `,
    )
    .join('');
}
setInterval(() => {
  if (!document.hidden) {
    loadVulns();
  }
}, 15000);
