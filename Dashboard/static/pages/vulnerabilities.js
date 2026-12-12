// Vulnerabilities page behavior; shared helpers are provided by base.js.
let allVulns = [];
let sortKey = 'standards';
let sortAsc = false;
let currentDecision = '';

// Standards-only ranking (risk_scoring/standards_priority.py), computed by the API.
const DECISION_RANK = { Act: 3, Attend: 2, 'Track*': 1, Track: 0 };
const DECISION_COLOR = {
  Act: 'var(--critical)',
  Attend: 'var(--high)',
  'Track*': 'var(--medium)',
  Track: 'var(--text-muted)',
};

// Cards and table use the same response, including stored historical findings.
loadVulns();
CaveOT.onScanState((running, changed) => {
  if (changed) loadVulns();
});

function loadSummaryStats() {
  const ids = { Act: 'vs-act', Attend: 'vs-attend', 'Track*': 'vs-track-star', Track: 'vs-track' };
  for (const [decision, id] of Object.entries(ids))
    document.getElementById(id).textContent = allVulns.filter(
      (v) => v.standards?.decision === decision,
    ).length;
  const unrated = allVulns.filter((v) => v.standards && !v.standards.decision).length;
  document.getElementById('applicability-counts').textContent =
    `${allVulns.length} CVE findings` + (unrated ? ` · ${unrated} on devices that need a standards rating` : '');
  document.getElementById('ssvc-counts').textContent =
    'Ranked by CISA SSVC decision → NIST SP 800-61 incident signs → CVSS v3.1 Environmental (FIPS 199) → EPSS';
}

function setDecision(decision, button) {
  currentDecision = decision;
  activate(button);
  applyVulnFilters();
}
// Highlight one button within its own filter bar only.
function activate(button) {
  if (!button) return;
  button.parentElement.querySelectorAll('.filter-btn').forEach((b) => b.classList.remove('active'));
  button.classList.add('active');
}
// Same order as standards_priority.priority_key: decision, incident indicator,
// CVSS Environmental severity, EPSS, then CVE id and device. Unrated rows last.
function standardsCompare(a, b) {
  const key = (v) => {
    const s = v.standards || {};
    const rank = s.decision ? DECISION_RANK[s.decision] : -1;
    return [rank, s.incident_indicator ? 1 : 0, s.severity ?? -1, s.epss ?? -1];
  };
  const ka = key(a),
    kb = key(b);
  for (let i = 0; i < ka.length; i++) if (ka[i] !== kb[i]) return kb[i] - ka[i];
  return (
    String(a.cve_id).localeCompare(String(b.cve_id)) ||
    String(a.device_type).localeCompare(String(b.device_type))
  );
}

async function loadVulns() {
  const loading = document.getElementById('vuln-loading');
  const wrap = document.getElementById('vuln-table-wrap');
  loading.style.display = 'block';
  try {
    const response = await fetch('/api/vulnerabilities?limit=1000&order=standards');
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
      (!currentDecision || v.standards?.decision === currentDecision) &&
      (!from || (day && day >= from)) &&
      (!to || (day && day <= to)) &&
      [v.cve_id, deviceLabel(v)].some((text) => (text || '').toLowerCase().includes(query))
    );
  });
  const empty = sortKey === 'discovered_at' || sortKey === 'cve_id' ? '' : 0;
  if (sortKey === 'standards') {
    rows.sort((a, b) => (sortAsc ? -standardsCompare(a, b) : standardsCompare(a, b)));
    return renderVulns(rows);
  }
  rows.sort((a, b) => {
    const av = a[sortKey] ?? empty,
      bv = b[sortKey] ?? empty;
    const cmp = typeof av === 'string' ? av.localeCompare(String(bv)) : av - bv;
    return sortAsc ? cmp : -cmp;
  });
  renderVulns(rows);
}

let shownRows = []; // rows currently in the table, for the "Why" popup

function decisionBadge(decision, size = 12) {
  return `<span style="font-family:'Share Tech Mono',monospace;font-size:${size}px;font-weight:700;color:${DECISION_COLOR[decision]};border:1px solid currentColor;border-radius:3px;padding:2px 6px">${escapeHtml(decision.toUpperCase())}</span>`;
}

function decisionCell(v, index) {
  const s = v.standards;
  if (!s) return '<span style="color:var(--text-muted)">—</span>';
  if (!s.decision)
    return `<span style="font-size:11px;color:var(--accent-orange)" title="${escapeHtml(s.message || '')}">NEEDS RATING</span>`;
  return `
    ${decisionBadge(s.decision)}
    ${s.incident_indicator ? `<span style="margin-left:4px;font-size:9px;font-weight:700;color:var(--accent-red)" title="${escapeHtml((s.incident_indicators || []).join('; '))}">INCIDENT SIGN</span>` : ''}
    <div style="font-family:'Share Tech Mono',monospace;font-size:11px;margin-top:4px">Severity ${escapeHtml(s.severity)}</div>
    <button type="button" class="why-btn" onclick="showWhy(${index})" aria-haspopup="dialog">Why?</button>`;
}

// Full explanation of one CISA decision, shown in a popup instead of inside the row.
function showWhy(index) {
  const v = shownRows[index];
  const s = v?.standards;
  if (!s?.decision) return;
  const d = s.ssvc || {};
  const fips = s.fips199 || {};
  const row = (label, value, basis) =>
    `<tr><td>${label}</td><td><b>${escapeHtml(value)}</b>${basis ? `<div style="color:var(--text-muted);font-size:12px">${escapeHtml(basis)}</div>` : ''}</td></tr>`;
  document.getElementById('why-title').innerHTML =
    `${escapeHtml(v.cve_id)} &nbsp; ${decisionBadge(s.decision, 11)}`;
  document.getElementById('why-sub').textContent =
    `${deviceName(v)} · ${v.vendor || ''} ${v.product || ''} · ${v.ip}:${v.port} · severity ${s.severity}`;
  document.getElementById('why-body').innerHTML = `
    <h4>CISA SSVC decision</h4>
    <table>
      ${row('Timeline', s.timeline)}
      ${row('Exploitation', d.exploitation, d.exploitation_basis)}
      ${row('Automatable', d.automatable, d.automatable_basis)}
      ${row('Technical impact', d.technical_impact, d.technical_impact_basis)}
      ${row('Mission & well-being', d.mission_and_well_being, `${d.mission_prevalence} mission, ${d.public_well_being} well-being (CISA SSVC Tables 5, 6, 8)`)}
    </table>
    <h4>Tie-breakers</h4>
    <table>
      ${row('Incident indicators', s.incident_indicators?.length ? s.incident_indicators.join('; ') : 'none', 'NIST SP 800-61r2 §3.2.2')}
      ${row('Severity', s.severity, s.severity_basis)}
      ${row('EPSS', `${(Number(s.epss ?? v.epss) * 100).toFixed(2)}%`, 'FIRST EPSS exploit probability (30 days)')}
    </table>
    <h4>Device rating</h4>
    <table>
      ${row('FIPS 199', `C ${fips.C}, I ${fips.I}, A ${fips.A}`)}
      ${row(`Profile (${s.profile_version}, draft)`, s.profile_reason)}
    </table>`;
  const dialog = document.getElementById('why-detail');
  if (!dialog.open) dialog.showModal();
}

function closeWhy() {
  document.getElementById('why-detail').close();
}

function renderVulns(data) {
  document.getElementById('vuln-count').textContent =
    `Showing ${data.length} of ${allVulns.length} loaded CVE associations`;
  const tbody = document.getElementById('vuln-tbody');
  if (!data.length) {
    tbody.innerHTML = `<tr><td colspan="9" class="text-center py-5" style="color:var(--text-muted);font-family:'Share Tech Mono',monospace;font-size:12px">NO VULNERABILITIES FOUND</td></tr>`;
    return;
  }
  shownRows = data;
  tbody.innerHTML = data
    .map(
      (v, index) => `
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
            <td>${deviceCell(v, `${v.ip}:${v.port}`)}</td>
            <td><span class="zone-${escapeHtml(v.zone)}">${escapeHtml(v.zone)}</span></td>
            <td>
                <span style="font-family:'Share Tech Mono',monospace;font-size:13px;font-weight:600;color:${riskColor(v.cvss)}">${v.cvss}</span>
            </td>
            <td>
                <div style="font-family:'Share Tech Mono',monospace;font-size:12px">${(v.epss * 100).toFixed(2)}%</div>
                <div style="font-size:10px;color:var(--text-muted)">exploit prob</div>
            </td>
            <td style="min-width:150px">${decisionCell(v, index)}</td><td style="min-width:220px;max-width:360px">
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
CaveOT.pollWhenChanged(['/api/vulnerabilities?limit=1000&order=standards'], loadVulns);
