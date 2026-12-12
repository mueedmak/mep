// Evidence page behavior; shared helpers are provided by base.js.
let evidenceVerified = false,
  evidenceToken = '',
  evidenceAsset,
  evidenceFindings = [];
const evidenceMessage = document.getElementById('evidence-message');
// Success and error messages share one banner; errors are shown in red.
function showEvidenceMessage(text, isError = false) {
  evidenceMessage.textContent = text;
  evidenceMessage.classList.toggle('error', isError);
}
function evidenceCell(text, style = '') {
  const td = document.createElement('td');
  td.textContent = text ?? '';
  if (style) td.style.cssText = style;
  return td;
}
const APPLICABILITY_COLOURS = {
  CONFIRMED: 'var(--accent-red)',
  POTENTIAL: 'var(--accent-orange)',
  NOT_AFFECTED: 'var(--accent-green)',
};
function evidenceChip(text, colour) {
  const span = document.createElement('span');
  span.className = 'ev-chip';
  span.style.color = colour;
  span.textContent = text;
  return span;
}
function renderEvidenceSummary(asset, findings, latest) {
  const identity = document.getElementById('evidence-identity');
  identity.replaceChildren();
  for (const [label, value] of [
    ['Device', deviceName(asset)],
    ['Vendor', asset.vendor],
    ['Product', asset.product],
    ['Firmware', asset.firmware],
    ['Endpoint', `${asset.ip}:${asset.port}`],
    ['Zone', asset.zone],
    ['Identity source', asset.identity_source],
  ]) {
    const cell = document.createElement('div');
    const name = document.createElement('span');
    const text = document.createElement('span');
    name.textContent = label;
    text.textContent = value || '—';
    cell.append(name, text);
    identity.append(cell);
  }
  document.getElementById('ev-stat-identity').textContent = asset.identity_verified
    ? 'VERIFIED'
    : asset.evidence_status || 'UNVERIFIED';
  document.getElementById('ev-stat-identity-sub').textContent = asset.identity_verified
    ? 'vendor, product and firmware verified'
    : 'not yet verified by an analyst';
  document.getElementById('ev-stat-inventory').textContent = asset.inventory_status || '—';
  const patch = latest?.patch_date;
  document.getElementById('ev-stat-patch').textContent = patch
    ? new Date(patch).toISOString().slice(0, 10)
    : 'UNKNOWN';
  document.getElementById('ev-stat-eol').textContent =
    asset.firmware_eol == null
      ? 'vendor support unknown'
      : asset.firmware_eol
        ? 'firmware end of life'
        : 'firmware supported by vendor';
  const confirmed = findings.filter((v) => v.applicability === 'CONFIRMED').length;
  const potential = findings.filter((v) => v.applicability === 'POTENTIAL').length;
  document.getElementById('ev-stat-cves').textContent = findings.length;
  document.getElementById('ev-stat-cves-sub').textContent =
    `${confirmed} confirmed / ${potential} potential`;
}
async function evidenceRequest(url, options) {
  const r = await fetch(url, options);
  const d = await r.json();
  if (!r.ok) throw Error(d.error || 'Request failed');
  return d;
}
async function loadEvidence() {
  try {
    const selected = document.getElementById('evidence-asset').value;
    const d = await evidenceRequest('/api/evidence/assets/' + selected);
    if (document.getElementById('evidence-asset').value !== selected) return;
    evidenceAsset = selected;
    evidenceToken = d.identity_fingerprint;
    renderEvidenceSummary(d.asset, d.findings, d.history[0]);
    document.getElementById('evidence-ack').checked = false;
    for (const k of ['vendor', 'product', 'firmware'])
      document.getElementById('evidence-' + k).value = d.asset[k] || '';
    for (const k of ['source', 'rationale', 'patch', 'eol'])
      document.getElementById('evidence-' + k).value = '';
    if (d.history.length) {
      const latest = d.history[0];
      document.getElementById('evidence-patch').value = latest.patch_date
        ? new Date(latest.patch_date).toISOString().slice(0, 10)
        : '';
      document.getElementById('evidence-eol').value =
        latest.firmware_eol == null ? '' : String(latest.firmware_eol);
      document.getElementById('evidence-source').value = latest.source;
      document.getElementById('evidence-rationale').value = latest.rationale;
    }
    const history = document.getElementById('evidence-history');
    history.replaceChildren();
    for (const h of d.history) {
      const tr = document.createElement('tr');
      tr.append(
        evidenceCell(h.created_at, 'white-space:nowrap;font-size:12px;color:var(--text-muted)'),
        evidenceCell(h.reviewer),
        evidenceCell(h.inventory_status),
        evidenceCell(h.rationale, 'font-size:12px;color:var(--text-secondary)'),
        evidenceCell(h.source, 'font-size:12px;color:var(--text-secondary);word-break:break-word'),
      );
      history.append(tr);
    }
    if (!d.history.length) {
      const tr = document.createElement('tr');
      tr.append(evidenceCell('No analyst reviews recorded for this device yet.', 'color:var(--text-muted)'));
      tr.firstChild.colSpan = 5;
      history.append(tr);
    }
    document.getElementById('evidence-history-count').textContent =
      `${d.history.length} review${d.history.length === 1 ? '' : 's'}`;
    document.getElementById('evidence-inventory').value = d.asset.inventory_status;
    evidenceFindings = d.findings;
    evidenceVerified = d.asset.identity_verified;
    const advisorySelect = document.getElementById('advisory-cve');
    advisorySelect.replaceChildren();
    for (const v of d.findings.filter((v) => v.source_references?.length)) {
      const o = document.createElement('option');
      o.value = v.cve_id;
      o.textContent = v.cve_id;
      advisorySelect.append(o);
    }
    advisoryReferences();
    document.getElementById('evidence-findings').replaceChildren();
    for (const v of d.findings) {
      const tr = document.createElement('tr');
      const cve = evidenceCell(v.cve_id, 'white-space:nowrap;font-family:\'Share Tech Mono\',monospace;color:var(--accent-cyan)');
      const applicability = document.createElement('td');
      applicability.append(
        evidenceChip(v.applicability, APPLICABILITY_COLOURS[v.applicability] || 'var(--text-muted)'),
      );
      const reason = evidenceCell(v.applicability_evidence, 'font-size:12px;color:var(--text-secondary)');
      const actions = document.createElement('td');
      actions.style.textAlign = 'right';
      const button = document.createElement('button');
      button.className = 'btn-ot';
      button.style.whiteSpace = 'nowrap';
      button.innerHTML = '<i class="bi bi-clipboard-check"></i> JUDGE';
      button.onclick = () => openJudge(v.cve_id, button);
      actions.append(button);
      tr.append(cve, applicability, reason, actions);
      document.getElementById('evidence-findings').append(tr);
    }
    if (!d.findings.length) {
      const tr = document.createElement('tr');
      tr.append(evidenceCell('No CVE findings for this device.', 'color:var(--text-muted)'));
      tr.firstChild.colSpan = 4;
      document.getElementById('evidence-findings').append(tr);
    }
  } catch (e) {
    showEvidenceMessage(e.message, true);
  }
}
async function saveEvidence(event) {
  event.preventDefault();
  const eol = document.getElementById('evidence-eol').value;
  const verified = document.getElementById('evidence-ack').checked;
  try {
    await evidenceRequest('/api/evidence/assets/' + evidenceAsset, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        identity_fingerprint: evidenceToken,
        reviewer: document.getElementById('evidence-reviewer').value,
        source: document.getElementById('evidence-source').value,
        rationale: document.getElementById('evidence-rationale').value,
        patch_date: document.getElementById('evidence-patch').value,
        firmware_eol: eol === '' ? null : eol === 'true',
        inventory_status: document.getElementById('evidence-inventory').value,
        verify_identity: verified,
        verified_identity: verified
          ? Object.fromEntries(
              ['vendor', 'product', 'firmware'].map((k) => [
                k,
                document.getElementById('evidence-' + k).value,
              ]),
            )
          : null,
        acknowledge_identity: verified,
      }),
    });
    showEvidenceMessage('Evidence saved. Applicability and policies reassessed.');
    await loadEvidence();
  } catch (e) {
    showEvidenceMessage(e.message, true);
  }
}
// The NVD record is fetched automatically; if this one is missing or expired,
// fetch it now so the analyst always judges against the current source.
async function openJudge(cveId, button) {
  button.disabled = true;
  try {
    let finding = evidenceFindings.find((v) => v.cve_id === cveId);
    if (!finding.source_current) {
      button.textContent = 'FETCHING NVD…';
      await evidenceRequest('/api/evidence/sources/' + encodeURIComponent(cveId) + '/refresh', {
        method: 'POST',
      });
      await loadEvidence();
      finding = evidenceFindings.find((v) => v.cve_id === cveId);
      if (!finding) throw Error(`${cveId} is no longer a finding for this device.`);
    }
    document.getElementById('judge-title').textContent = 'Judge ' + cveId;
    document.getElementById('judge-sub').textContent =
      `Currently ${finding.applicability} — ${finding.applicability_evidence || 'no automatic reason recorded'}`;
    document.getElementById('judge-body').replaceChildren(applicabilityForm(finding, evidenceVerified));
    document.getElementById('judge-dialog').showModal();
  } catch (e) {
    showEvidenceMessage(e.message, true);
  } finally {
    button.disabled = false;
    button.innerHTML = '<i class="bi bi-clipboard-check"></i> JUDGE';
  }
}
function closeJudge() {
  document.getElementById('judge-dialog').close();
}
document.getElementById('judge-dialog').addEventListener('click', (event) => {
  if (event.target.id === 'judge-dialog') closeJudge();
});
function applicabilityForm(finding, verified) {
  const details = document.createElement('div');
  details.className = 'ev-finding-form';
  const help = document.createElement('div');
  help.className = 'ev-small';
  help.textContent =
    verified && finding.source_current
      ? 'Review every product, firmware, component and configuration condition in the cited source. This records analyst judgment; it does not operate devices.'
      : 'Verify the vendor, product and firmware in the form above before judging its CVEs.';
  details.append(help);
  if (!verified || !finding.source_current) return details;
  const form = document.createElement('form'),
    status = document.createElement('select');
  status.className = 'form-select';
  status.setAttribute('aria-label', 'Applicability disposition');
  for (const [value, label] of [
    ['POTENTIAL', 'Potential — further review needed'],
    ['CONFIRMED', 'Confirmed by analyst'],
    ['NOT_AFFECTED', 'Not affected — analyst assessment'],
  ]) {
    const o = document.createElement('option');
    o.value = value;
    o.textContent = label;
    status.append(o);
  }
  const source = document.createElement('select');
  source.className = 'form-select';
  source.setAttribute('aria-label', 'Applicability evidence source');
  for (const url of new Set([
    finding.source_url,
    ...(finding.source_references || []).map((r) => r.url),
  ])) {
    const o = document.createElement('option');
    o.value = url;
    o.textContent = url;
    source.append(o);
  }
  const rationale = document.createElement('textarea'),
    conditions = document.createElement('textarea');
  for (const [input, min, label] of [
    [rationale, 20, 'Rationale for the disposition'],
    [
      conditions,
      40,
      'Verified prerequisites, affected model, firmware ranges, and every AND or component condition',
    ],
  ]) {
    input.className = 'form-control';
    input.required = true;
    input.minLength = min;
    input.maxLength = 4000;
    input.placeholder = label;
    input.setAttribute('aria-label', label);
  }
  const acknowledge = document.createElement('input');
  acknowledge.type = 'checkbox';
  acknowledge.required = true;
  const label = document.createElement('label');
  label.className = 'ev-small';
  label.style.cssText = 'display:flex;gap:8px;align-items:flex-start';
  label.append(
    acknowledge,
    document.createTextNode(' I reviewed all applicability conditions against the cited evidence.'),
  );
  const button = document.createElement('button');
  button.className = 'btn-ot';
  button.type = 'submit';
  button.textContent = 'SAVE ASSESSMENT';
  form.className = 'ev-finding-form';
  form.append(status, source, rationale, conditions, label, button);
  form.onsubmit = async (event) => {
    event.preventDefault();
    button.disabled = true;
    try {
      await evidenceRequest(
        `/api/evidence/assets/${evidenceAsset}/findings/${finding.cve_id}/review`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            review_token: finding.review_token,
            reviewer: document.getElementById('evidence-reviewer').value,
            disposition: status.value,
            source_url: source.value,
            rationale: rationale.value,
            conditions: conditions.value,
            acknowledge_conditions: acknowledge.checked,
          }),
        },
      );
      closeJudge();
      showEvidenceMessage('Analyst applicability assessment saved.');
      await loadEvidence();
    } catch (e) {
      showEvidenceMessage(e.message, true);
    } finally {
      button.disabled = false;
    }
  };
  details.append(form);
  return details;
}
function advisoryReferences() {
  const selected = evidenceFindings.find(
    (v) => v.cve_id === document.getElementById('advisory-cve').value,
  );
  const list = document.getElementById('advisory-source');
  list.replaceChildren();
  for (const ref of selected?.source_references || []) {
    const o = document.createElement('option');
    o.value = ref.url;
    o.textContent = ref.url;
    list.append(o);
  }
}
async function saveAdvisory(event) {
  event.preventDefault();
  try {
    await evidenceRequest(
      '/api/evidence/sources/' +
        encodeURIComponent(document.getElementById('advisory-cve').value) +
        '/advisories',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          source_url: document.getElementById('advisory-source').value,
          title: document.getElementById('advisory-title').value,
          text: document.getElementById('advisory-text').value,
          reviewer: document.getElementById('evidence-reviewer').value,
        }),
      },
    );
    showEvidenceMessage('Advisory passage saved. Existing recommendations need regeneration before approval.');
  } catch (e) {
    showEvidenceMessage(e.message, true);
  }
}
(async () => {
  try {
    const who = await evidenceRequest('/api/session');
    if (who.username) {
      document.getElementById('evidence-reviewer').value = who.username;
      document.getElementById('evidence-reviewer').readOnly = true;
    }
    const assets = await evidenceRequest('/api/assets');
    for (const a of assets) {
      const o = document.createElement('option');
      o.value = a.id;
      o.textContent = `${deviceLabel(a)} — ${a.ip}:${a.port}`;
      document.getElementById('evidence-asset').append(o);
    }
    if (assets.length) await loadEvidence();
  } catch (e) {
    showEvidenceMessage(e.message, true);
  }
})();
