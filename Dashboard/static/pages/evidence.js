// Evidence page behavior; shared helpers are provided by base.js.
let evidenceToken = '',
  evidenceAsset,
  evidenceFindings = [];
const evidenceMessage = document.getElementById('evidence-message');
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
    document.getElementById('evidence-identity').textContent =
      `${d.asset.vendor} ${d.asset.product}\nFirmware: ${d.asset.firmware}\nEndpoint: ${d.asset.ip}:${d.asset.port}\nEvidence: ${d.asset.evidence_status} | Inventory: ${d.asset.inventory_status}`;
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
      const p = document.createElement('p');
      p.textContent = `${h.created_at} — ${h.reviewer}: ${h.inventory_status}. ${h.rationale} Source: ${h.source}`;
      history.append(p);
    }
    if (!d.history.length) history.textContent = 'No analyst reviews recorded.';
    document.getElementById('evidence-inventory').value = d.asset.inventory_status;
    evidenceFindings = d.findings;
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
      const row = document.createElement('div');
      row.className = 'my-3';
      const label = document.createElement('div');
      label.textContent = `${v.cve_id} | ${v.applicability} | ${v.source_current ? 'Current NVD source' : v.source_fetched_at ? 'Source refresh required' : 'Source not retrieved'}`;
      row.append(label);
      const reason = document.createElement('small');
      reason.textContent = v.applicability_evidence || '';
      row.append(reason);
      const button = document.createElement('button');
      button.className = 'btn-ot ms-2';
      button.textContent = 'Refresh NVD evidence';
      button.onclick = () => refreshEvidenceSource(v.cve_id, button);
      row.append(button);
      row.append(applicabilityForm(v, d.asset.identity_verified));
      document.getElementById('evidence-findings').append(row);
    }
  } catch (e) {
    evidenceMessage.textContent = e.message;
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
    evidenceMessage.textContent = 'Evidence saved. Applicability and policies reassessed.';
    await loadEvidence();
  } catch (e) {
    evidenceMessage.textContent = e.message;
  }
}
async function refreshEvidenceSource(id, button) {
  button.disabled = true;
  try {
    await evidenceRequest('/api/evidence/sources/' + encodeURIComponent(id) + '/refresh', {
      method: 'POST',
    });
    evidenceMessage.textContent = 'NVD source saved and applicability reassessed.';
    await loadEvidence();
  } catch (e) {
    evidenceMessage.textContent = e.message;
  } finally {
    button.disabled = false;
  }
}
function applicabilityForm(finding, verified) {
  const details = document.createElement('details'),
    summary = document.createElement('summary');
  summary.textContent = 'Record analyst applicability assessment';
  details.append(summary);
  const help = document.createElement('p');
  help.textContent =
    verified && finding.source_current
      ? 'Review every product, firmware, component and configuration condition in the cited source. This records analyst judgment; it does not operate devices.'
      : 'Verify asset identity and retrieve current source evidence before recording applicability.';
  details.append(help);
  if (!verified || !finding.source_current) return details;
  const form = document.createElement('form'),
    status = document.createElement('select');
  status.className = 'form-select mb-2';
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
  source.className = 'form-select mb-2';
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
    input.className = 'form-control mb-2';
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
  label.append(
    acknowledge,
    document.createTextNode(' I reviewed all applicability conditions against the cited evidence.'),
  );
  const button = document.createElement('button');
  button.className = 'btn-ot my-2';
  button.type = 'submit';
  button.textContent = 'Save analyst assessment';
  form.append(status, source, rationale, conditions, label, document.createElement('br'), button);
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
      evidenceMessage.textContent = 'Analyst applicability assessment saved.';
      await loadEvidence();
    } catch (e) {
      evidenceMessage.textContent = e.message;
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
    evidenceMessage.textContent =
      'Advisory passage saved. Existing recommendations need regeneration before approval.';
  } catch (e) {
    evidenceMessage.textContent = e.message;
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
      o.textContent = `${a.device_type || a.product} — ${a.ip}:${a.port}`;
      document.getElementById('evidence-asset').append(o);
    }
    if (assets.length) await loadEvidence();
  } catch (e) {
    evidenceMessage.textContent = e.message;
  }
})();
