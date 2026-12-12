// Remediation page behavior; shared helpers are provided by base.js.
let rmRecs = [];
let rmPollTimer = null;
let rmRecommendationRequest = 0;
const rmDecisionDrafts = new Map();
// Candidates: confirmed findings whose CISA SSVC decision is Act or Attend.
const CANDIDATES_URL = '/api/remediation/candidates';
const SSVC_COLOR = { Act: 'var(--critical)', Attend: 'var(--high)', 'Track*': 'var(--medium)', Track: 'var(--text-muted)' };
function ssvcBadge(decision) {
  if (!decision) return '';
  return `<span style="font-family:'Share Tech Mono',monospace;font-size:10px;font-weight:700;color:${SSVC_COLOR[decision] || 'var(--text-muted)'};border:1px solid currentColor;border-radius:3px;padding:1px 5px">${escapeHtml(decision.toUpperCase())}</span>`;
}
function candidateDecision(c) {
  const s = c.standards || {};
  if (!s.decision)
    return `<span style="font-size:11px;color:var(--accent-orange)" title="${escapeHtml(s.message || '')}">NEEDS RATING</span>`;
  const d = s.ssvc || {};
  return `${ssvcBadge(s.decision)}
    ${s.incident_indicator ? '<span style="margin-left:4px;font-size:9px;font-weight:700;color:var(--accent-red)">INCIDENT SIGN</span>' : ''}
    <div style="font-size:10px;color:var(--text-muted);margin-top:3px;white-space:normal;max-width:260px">
      Severity ${escapeHtml(s.severity)} · ${escapeHtml(d.exploitation)} / automatable ${escapeHtml(d.automatable)} / ${escapeHtml(d.technical_impact)} / mission ${escapeHtml(d.mission_and_well_being)}
      <div>${escapeHtml(s.timeline || '')}</div>
    </div>`;
}

// Saved recommendations remain reviewable even while monitoring is stopped.
loadAll();
CaveOT.onScanState((running, changed) => {
  if (running && changed) {
    loadAll();
  }
});
function loadAll() {
  loadRecommendations();
  loadCandidates();
}

function verdictBadge(v) {
  const map = {
    ALLOW: ['#00ff88', 'rgba(0,255,136,0.1)'],
    NEEDS_REVIEW: ['var(--accent-orange)', 'rgba(255,140,0,0.1)'],
    BLOCK: ['var(--accent-red)', 'rgba(255,51,85,0.12)'],
  };
  const [c, bg] = map[v] || ['var(--text-muted)', 'transparent'];
  return `<span style="font-family:'Share Tech Mono',monospace;font-size:9px;font-weight:700;color:${c};background:${bg};border:1px solid ${c};border-radius:2px;padding:2px 6px">${v}</span>`;
}

function statusBadge(s) {
  const map = {
    PENDING: 'var(--text-muted)',
    APPROVED: 'var(--accent-green)',
    REJECTED: 'var(--accent-red)',
    DEFERRED: 'var(--accent-orange)',
  };
  return `<span style="font-family:'Share Tech Mono',monospace;font-size:10px;color:${map[s] || 'var(--text-muted)'}">${s}</span>`;
}

// Flask's jsonify already deserializes JSONB columns (psycopg2 hands them
// back as native Python lists/dicts) — so rec.gatekeeper_reasons etc. arrive
// as real JS arrays/objects already, not JSON strings. JSON.parse() on an
// already-parsed array throws (silently swallowed by try/catch), which is
// why reasons/context/matched-rules were rendering as empty. This helper
// handles both shapes defensively either way.
function parseMaybeJSON(v, fallback) {
  if (v == null) return fallback;
  if (typeof v === 'string') {
    try {
      return JSON.parse(v);
    } catch (e) {
      return fallback;
    }
  }
  return v;
}

function gatekeeperReasonShort(rec) {
  if (rec.gatekeeper_verdict === 'ALLOW') return 'no issues flagged';
  const reasons = parseMaybeJSON(rec.gatekeeper_reasons, []);
  if (!reasons.length) return '';
  const first = reasons[0];
  return first.length > 90 ? first.slice(0, 90) + '…' : first;
}

// Blocked and historical advice are hidden unless their toggles are on.
function recommendationsUrl() {
  const params = new URLSearchParams();
  if (document.getElementById('rm-show-blocked').checked) params.set('show_blocked', '1');
  if (document.getElementById('rm-show-history').checked) params.set('show_historical', '1');
  const query = params.toString();
  return '/api/remediation/' + (query ? '?' + query : '');
}

async function loadRecommendations() {
  const request = ++rmRecommendationRequest;
  rememberDecisionDrafts();
  document.getElementById('rm-rec-loading').style.display = 'block';
  document.getElementById('rm-rec-wrap').style.display = 'none';
  try {
    const r = await fetch(recommendationsUrl());
    const data = await r.json();
    if (request !== rmRecommendationRequest) return;

    // API returned an error object instead of an array
    if (!r.ok || !Array.isArray(data)) {
      document.getElementById('rm-rec-loading').style.display = 'none';
      document.getElementById('rm-rec-wrap').style.display = 'block';
      document.getElementById('rm-rec-tbody').innerHTML =
        `<tr><td colspan="6" class="text-center py-4" style="color:var(--accent-red);font-family:'Share Tech Mono',monospace;font-size:12px">
                    ERROR: ${escapeHtml(data.error || 'Unknown server error')}</td></tr>`;
      return;
    }

    const selectedAsset = new URLSearchParams(window.location.search).get('asset_id');
    rmRecs = selectedAsset ? data.filter((rec) => String(rec.asset_id) === selectedAsset) : data;
    document.getElementById('rm-rec-loading').style.display = 'none';
    document.getElementById('rm-rec-wrap').style.display = 'block';
    document.getElementById('rm-rec-count').textContent = rmRecs.length + ' recommendations';

    const total = rmRecs.length;
    const current = rmRecs.filter((r) => !r.evidence_stale && r.evidence_fingerprint);
    const pending = current.filter((r) => r.status === 'PENDING').length;
    const approved = current.filter((r) => r.status === 'APPROVED').length;
    const rejected = rmRecs.filter((r) => r.status === 'REJECTED').length;
    const blocked = rmRecs.filter((r) => r.gatekeeper_verdict === 'BLOCK').length;
    document.getElementById('rm-total').textContent = total;
    document.getElementById('rm-blocked-sub').textContent = blocked + ' blocked by gatekeeper';
    document.getElementById('rm-pending').textContent = pending;
    document.getElementById('rm-approved').textContent = approved;
    const hiddenHistory = Number(r.headers.get('X-Historical-Hidden') || 0);
    const needsRegeneration = rmRecs.filter((x) => !x.historical && x.evidence_stale).length;
    document.getElementById('rm-rejected-sub').textContent = hiddenHistory
      ? `${hiddenHistory} historical records hidden`
      : `${rmRecs.length - current.length} historical / stale records`;
    if (needsRegeneration)
      document.getElementById('rm-rejected-sub').textContent += ` · ${needsRegeneration} need regeneration`;
    document.getElementById('rm-blocked').textContent = blocked;

    const tbody = document.getElementById('rm-rec-tbody');
    // Capture edits made while the request was in flight, before replacing rows.
    rememberDecisionDrafts();
    const expanded = Array.from(tbody.querySelectorAll('tr[id^="detail-"]'))
      .filter((row) => row.style.display !== 'none')
      .map((row) => row.id);
    if (!rmRecs.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="text-center py-4" style="color:var(--text-muted);font-family:'Share Tech Mono',monospace;font-size:12px">No recommendations yet. Confirm CVE applicability before generation; policy actions are available in the evidence review.</td></tr>`;
      return;
    }
    tbody.innerHTML = rmRecs.map((rec) => renderRow(rec)).join('');
    for (const field of tbody.querySelectorAll('textarea[id^="decision-note-"]')) {
      field.value = rmDecisionDrafts.get(field.id) || '';
    }
    for (const id of expanded) {
      const row = document.getElementById(id);
      if (row) row.style.display = 'table-row';
    }
    const pendingIds = new Set(
      rmRecs.filter((rec) => rec.status === 'PENDING').map((rec) => 'decision-note-' + rec.id),
    );
    for (const id of rmDecisionDrafts.keys()) {
      if (!pendingIds.has(id)) rmDecisionDrafts.delete(id);
    }
  } catch (e) {
    if (request !== rmRecommendationRequest) return;
    console.error('Recommendations error:', e);
    document.getElementById('rm-rec-loading').style.display = 'none';
    document.getElementById('rm-rec-wrap').style.display = 'block';
    document.getElementById('rm-rec-tbody').innerHTML =
      `<tr><td colspan="6" class="text-center py-4" style="color:var(--accent-red);font-family:'Share Tech Mono',monospace;font-size:12px">
                NETWORK ERROR — ${escapeHtml(e.message)}</td></tr>`;
  }
}

function rememberDecisionDrafts() {
  for (const field of document.querySelectorAll('#rm-rec-tbody textarea[id^="decision-note-"]')) {
    rmDecisionDrafts.set(field.id, field.value);
  }
}

function renderRow(rec) {
  const short =
    (rec.recommendation || '').length > 110
      ? rec.recommendation.slice(0, 110) + '…'
      : rec.recommendation;
  const decided = rec.status !== 'PENDING';
  const historical = rec.evidence_stale || !rec.evidence_fingerprint;
  const decisionCell = rec.historical
    ? `<span style="color:var(--text-muted);font-size:11px">Historical — this CVE is no longer a confirmed finding on the device</span>`
    : historical
    ? `<span style="color:var(--accent-orange)">Revalidation required</span><button class="btn-ot" onclick="generateOne(${rec.asset_id},'${escapeHtml(rec.cve_id)}',this,true)">REGENERATE</button>`
    : decided
      ? `<span style="font-family:'Share Tech Mono',monospace;font-size:10px;color:var(--text-muted)">${rec.decided_at ? rec.decided_at.substring(0, 16) : ''}</span>`
      : `<textarea id="decision-note-${rec.id}" class="form-control mb-2" maxlength="2000" aria-label="Decision rationale" placeholder="Review rationale (required for flagged advice)"></textarea><div class="d-flex gap-1">
             <button class="btn-ot-green" style="padding:4px 8px;font-size:10px" onclick="decide(${rec.id},'approve',this)">APPROVE</button>
             <button class="btn-ot-danger" style="padding:4px 8px;font-size:10px" onclick="decide(${rec.id},'reject',this)">REJECT</button>
             <button class="btn-ot" style="padding:4px 8px;font-size:10px;background:transparent;border-color:var(--border)" onclick="decide(${rec.id},'defer',this)">DEFER</button>
           </div>`;
  return `
        <tr>
            <td onclick="toggleDetail(${rec.id})" style="cursor:pointer">
                ${deviceCell(rec, `${rec.ip}:${rec.port}`)}
                <div style="font-size:11px"><span class="zone-${escapeHtml(rec.zone)}">${escapeHtml(rec.zone)}</span></div>
            </td>
            <td onclick="toggleDetail(${rec.id})" style="cursor:pointer">
                <a href="https://nvd.nist.gov/vuln/detail/${escapeHtml(rec.cve_id)}" target="_blank" style="font-family:'Share Tech Mono',monospace;font-size:11px;color:var(--accent-cyan);text-decoration:none">${escapeHtml(rec.cve_id)}</a>
                <div style="font-size:10px;color:var(--text-muted);margin-top:2px">${rec.standards?.decision ? `${ssvcBadge(rec.standards.decision)} severity ${escapeHtml(rec.standards.severity)}` : 'CISA decision unavailable'}</div>
            </td>
            <td onclick="toggleDetail(${rec.id})" style="cursor:pointer;font-size:12px;max-width:320px;white-space:normal">${escapeHtml(short)}</td>
            <td onclick="toggleDetail(${rec.id})" style="cursor:pointer;max-width:220px">
                ${verdictBadge(rec.gatekeeper_verdict)}
                <div style="font-size:10px;color:var(--text-muted);white-space:normal;margin-top:4px">${escapeHtml(gatekeeperReasonShort(rec))}</div>
            </td>
            <td>${statusBadge(rec.status)}</td>
            <td>${decisionCell}</td>
        </tr>
        <tr id="detail-${rec.id}" style="display:none">
            <td colspan="6" style="background:var(--bg-dark);padding:16px">
                ${renderDetail(rec)}
            </td>
        </tr>`;
}

function renderDetail(rec) {
  const ctx = parseMaybeJSON(rec.retrieved_context, []);
  const reasons = parseMaybeJSON(rec.gatekeeper_reasons, []);
  const matched = parseMaybeJSON(rec.gatekeeper_matched_rules, []);
  const mlSignal = parseMaybeJSON(rec.ml_confidence_signal, null);

  return `
    <div style="font-family:'Share Tech Mono',monospace;font-size:10px;color:var(--accent-green);letter-spacing:1px;margin-bottom:4px">FULL RECOMMENDATION</div>
    <div style="font-size:13px;color:var(--text-primary);margin-bottom:16px;padding:10px;background:rgba(0,255,136,0.04);border-left:3px solid var(--accent-green)">${escapeHtml(rec.recommendation || '—')}</div>
    <div class="row g-3">
        <div class="col-12 col-lg-6">
            <div style="font-family:'Share Tech Mono',monospace;font-size:10px;color:var(--accent-cyan);letter-spacing:1px;margin-bottom:4px">RATIONALE</div>
            <div style="font-size:12px;color:var(--text-secondary);margin-bottom:12px">${escapeHtml(rec.rationale || '—')}</div>
            <div style="font-family:'Share Tech Mono',monospace;font-size:10px;color:var(--accent-orange);letter-spacing:1px;margin-bottom:4px">OT SAFETY NOTE</div>
            <div style="font-size:12px;color:var(--text-secondary);margin-bottom:12px">${escapeHtml(rec.ot_safety_note || '—')}</div>
            <div style="font-family:'Share Tech Mono',monospace;font-size:10px;color:var(--text-muted);letter-spacing:1px;margin-bottom:4px">REFERENCES</div>
            ${ctx.length ? ctx.map((c) => `<div style="font-size:11px;color:var(--text-muted);margin-bottom:4px">• ${escapeHtml(typeof c === 'string' ? c : c.source || c.topic || 'Evidence')}<div>${escapeHtml(c.text || '')}</div></div>`).join('') : '<div style="font-size:11px;color:var(--text-muted)">none</div>'}
        </div>
        <div class="col-12 col-lg-6">
            <div style="font-family:'Share Tech Mono',monospace;font-size:10px;color:var(--accent-red);letter-spacing:1px;margin-bottom:4px">GATEKEEPER VERDICT: ${rec.gatekeeper_verdict}</div>
            ${reasons.map((r) => `<div style="font-size:12px;color:var(--text-secondary);margin-bottom:4px">• ${escapeHtml(r)}</div>`).join('') || '<div style="font-size:12px;color:var(--text-muted)">no flags raised</div>'}
            <div style="font-family:'Share Tech Mono',monospace;font-size:10px;color:var(--text-muted);letter-spacing:1px;margin:10px 0 4px">MATCHED POLICY RULES</div>
            <div style="font-size:12px;color:var(--text-secondary)">${escapeHtml(matched.join(', ') || 'none')}</div>
            <div style="font-family:'Share Tech Mono',monospace;font-size:10px;color:var(--accent-orange);letter-spacing:1px;margin:10px 0 4px">EVIDENCE CHECKS</div>
            ${groundingNote(rec)}
            <div style="font-family:'Share Tech Mono',monospace;font-size:10px;color:var(--text-muted);letter-spacing:1px;margin:10px 0 4px">ML COMPLIANCE SIGNAL (informational only)</div>
            <div style="font-size:12px;color:var(--text-secondary)">${mlSignal ? mlSignal.compliance_status + ' (score ' + Number(mlSignal.compliance_score).toFixed(2) + ')' : 'no policy_compliance record for this asset'}</div>
            <div style="font-family:'Share Tech Mono',monospace;font-size:10px;color:var(--text-muted);letter-spacing:1px;margin:10px 0 4px">MODEL</div>
            <div style="font-size:11px;color:var(--text-muted)">${escapeHtml(rec.llm_model || '—')} · model self-reported confidence ${rec.llm_confidence != null ? (rec.llm_confidence * 100).toFixed(0) + '%' : '—'}</div>
        </div>
    </div>`;
}

// Checks the advisor ran on the model output: every citation and version
// number must come from the evidence it was given.
function groundingNote(rec) {
  const warnings = parseMaybeJSON(rec.grounding_warnings, null);
  if (warnings === null)
    return '<div style="font-size:12px;color:var(--text-muted)">Not recorded for this older recommendation.</div>';
  if (!warnings.length)
    return '<div style="font-size:12px;color:var(--accent-green)">Citations and version numbers match the supplied evidence.</div>';
  return warnings
    .map((w) => `<div style="font-size:12px;color:var(--accent-orange);margin-bottom:4px">⚠ ${escapeHtml(w)}</div>`)
    .join('');
}

function toggleDetail(id) {
  const row = document.getElementById('detail-' + id);
  if (row) row.style.display = row.style.display === 'none' ? 'table-row' : 'none';
}

async function decide(id, action, btn) {
  btn.disabled = true;
  try {
    const note = document.getElementById('decision-note-' + id)?.value || '';
    const r = await fetch(`/api/remediation/${id}/${action}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ note }),
    });
    const d = await r.json();
    if (!d.success) {
      alert('Error: ' + d.message);
      btn.disabled = false;
      return;
    }
    loadRecommendations();
  } catch (e) {
    alert('Error: ' + e);
    btn.disabled = false;
  }
}

async function loadCandidates() {
  document.getElementById('rm-candidates-loading').style.display = 'block';
  document.getElementById('rm-candidates-wrap').style.display = 'none';
  try {
    const r = await fetch(CANDIDATES_URL);
    let candidates = await r.json();
    if (!r.ok || !Array.isArray(candidates))
      throw new Error(candidates.error || 'Candidates unavailable');
    const selectedAsset = new URLSearchParams(window.location.search).get('asset_id');
    if (selectedAsset) candidates = candidates.filter((c) => String(c.asset_id) === selectedAsset);
    document.getElementById('rm-candidates-loading').style.display = 'none';
    document.getElementById('rm-candidates-wrap').style.display = 'block';
    document.getElementById('rm-candidates-count').textContent = candidates.length + ' candidates';
    const tbody = document.getElementById('rm-candidates-tbody');
    if (!candidates.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="text-center py-4" style="color:var(--accent-green);font-family:'Share Tech Mono',monospace;font-size:12px">No confirmed CVE has a CISA SSVC decision of Act or Attend without current advice. Review applicability in Evidence review and check existing recommendations.</td></tr>`;
      return;
    }
    tbody.innerHTML = candidates
      .map(
        (c) => `
            <tr>
                <td>${deviceCell(c, `${c.ip}:${c.port}`)}</td>
                <td><span class="zone-${escapeHtml(c.zone)}">${escapeHtml(c.zone)}</span></td>
                <td><span style="font-family:'Share Tech Mono',monospace;font-size:11px;color:var(--accent-cyan)">${escapeHtml(c.cve_id)}</span></td>
                <td>${c.cvss}</td>
                <td>${escapeHtml(c.standards?.severity ?? '—')}</td>
                <td>${candidateDecision(c)}</td>
                <td><button class="btn-ot" style="padding:4px 10px;font-size:10px" onclick="generateOne(${c.asset_id}, '${escapeHtml(c.cve_id)}', this)">GENERATE</button></td>
            </tr>`,
      )
      .join('');
  } catch (e) {
    console.error('Candidates error:', e);
    document.getElementById('rm-candidates-loading').style.display = 'none';
    document.getElementById('rm-candidates-wrap').style.display = 'block';
    document.getElementById('rm-candidates-count').textContent = 'Unavailable';
    document.getElementById('rm-candidates-tbody').innerHTML =
      `<tr><td colspan="7" role="alert">Could not load candidates: ${escapeHtml(e.message)}. Use Refresh to retry.</td></tr>`;
  }
}

async function generateOne(assetId, cveId, btn, force = false) {
  const orig = btn.textContent;
  btn.textContent = 'GENERATING...';
  btn.disabled = true;
  try {
    const r = await fetch('/api/remediation/generate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ asset_id: assetId, cve_id: cveId, force }),
    });
    const d = await r.json();
    if (!d.success) {
      alert('Error: ' + d.message);
      btn.textContent = orig;
      btn.disabled = false;
      return;
    }
    loadAll();
  } catch (e) {
    alert('Error: ' + e);
    btn.textContent = orig;
    btn.disabled = false;
  }
}

async function generateAll() {
  const btn = document.getElementById('rm-generate-all-btn');
  const wrap = document.getElementById('rm-progress-wrap');
  const bar = document.getElementById('rm-progress-bar');
  const status = document.getElementById('rm-progress-status');
  btn.disabled = true;
  wrap.style.display = 'block';
  bar.style.width = '0%';
  status.textContent = 'Starting...';

  try {
    const response = await fetch('/api/remediation/generate/all', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    const data = await response.json();
    if (!response.ok || !data.success) {
      throw new Error(data.message || data.error || 'Request rejected');
    }
    startPollTimer();
  } catch (error) {
    generationFailed('Could not start generation: ' + error.message);
  }
}

function generationFailed(message) {
  if (rmPollTimer) clearInterval(rmPollTimer);
  rmPollTimer = null;
  document.getElementById('rm-generate-all-btn').disabled = false;
  document.getElementById('rm-progress-wrap').style.display = 'block';
  document.getElementById('rm-progress-status').textContent = message;
}

function startPollTimer() {
  if (rmPollTimer) clearInterval(rmPollTimer);
  let inFlight = false;
  rmPollTimer = setInterval(async () => {
    if (inFlight) return;
    inFlight = true;
    try {
      const r = await fetch('/api/remediation/generate/status');
      const d = await r.json();
      if (!r.ok || typeof d.running !== 'boolean' || !Array.isArray(d.errors)) {
        throw new Error(d.message || d.error || 'Invalid generation status');
      }
      const wrap = document.getElementById('rm-progress-wrap');
      const bar = document.getElementById('rm-progress-bar');
      const status = document.getElementById('rm-progress-status');
      const btn = document.getElementById('rm-generate-all-btn');
      const pct = d.total > 0 ? Math.round((d.completed / d.total) * 100) : 0;
      if (bar) bar.style.width = pct + '%';
      if (status)
        status.textContent = d.running
          ? `Generating ${d.completed}/${d.total}${d.current_asset ? ' — ' + d.current_asset : ''}...`
          : `Complete — ${d.completed}/${d.total} generated` +
            (d.errors.length ? `, ${d.errors.length} errors` : '');
      if (!d.running) {
        clearInterval(rmPollTimer);
        rmPollTimer = null;
        if (btn) btn.disabled = false;
        setTimeout(() => {
          if (wrap) {
            wrap.style.display = 'none';
          }
          if (bar) {
            bar.style.width = '0%';
          }
        }, 1500);
        loadAll();
      }
    } catch (error) {
      generationFailed('Generation status unavailable: ' + error.message);
    } finally {
      inFlight = false;
    }
  }, 2000);
}

// On page load check if a generation is already running and resume polling
async function checkGenerationStatus() {
  try {
    const r = await fetch('/api/remediation/generate/status');
    const d = await r.json();
    if (!r.ok) throw new Error(d.message || d.error || 'Status request failed');
    if (d.running) {
      document.getElementById('rm-progress-wrap').style.display = 'block';
      document.getElementById('rm-generate-all-btn').disabled = true;
      startPollTimer();
    }
  } catch (e) {
    generationFailed('Generation status unavailable: ' + e.message);
  }
}
checkGenerationStatus();
CaveOT.pollWhenChanged(
  () => [recommendationsUrl(), CANDIDATES_URL],
  loadAll,
);
