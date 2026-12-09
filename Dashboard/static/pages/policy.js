// Policy page behavior; shared helpers are provided by base.js.
let policyAssets = [],
  currentDecision = '',
  selectedAssetId = null,
  loadingPolicy = false;
const byId = (id) => document.getElementById(id);
const decisionStyle = {
  APPROVE: ['Passes checks', 'green', 'check-circle'],
  RESTRICT: ['Restrict', 'red', 'shield-exclamation'],
  REMEDIATE: ['Remediate', 'orange', 'tools'],
  NEEDS_REVIEW: ['Needs review', 'yellow', 'question-circle'],
};
const checkStyle = {
  PASS: ['Pass', 'green', 'check-circle'],
  FAIL: ['Fail', 'red', 'x-circle'],
  UNKNOWN: ['Missing evidence', 'yellow', 'question-circle'],
  NOT_APPLICABLE: ['Not applicable', 'muted', 'dash-circle'],
};
function textElement(tag, text, className = '') {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
}
function badge(style) {
  const node = textElement('span', '', 'policy-badge tone-' + style[1]);
  const icon = document.createElement('i');
  icon.className = 'bi bi-' + style[2];
  icon.setAttribute('aria-hidden', 'true');
  node.append(icon, document.createTextNode(style[0]));
  return node;
}
function result(asset) {
  const value = asset.key_factors;
  if (value && typeof value === 'object') return value;
  if (typeof value === 'string') {
    try {
      return JSON.parse(value) || {};
    } catch (e) {
      return {};
    }
  }
  return {};
}
function decision(asset) {
  const value = result(asset).decision;
  return Object.hasOwn(decisionStyle, value) ? value : 'NEEDS_REVIEW';
}
function ruleCounts(r) {
  const checks = Array.isArray(r.checks) ? r.checks : [];
  return {
    pass: checks.filter((c) => c.status === 'PASS').length,
    fail: checks.filter((c) => c.status === 'FAIL').length,
    missing: checks.filter((c) => c.status === 'UNKNOWN').length,
    notApplicable: checks.filter((c) => c.status === 'NOT_APPLICABLE').length,
  };
}
const analystLabels = {
  APPROVE: 'Approved by analyst',
  REJECT: 'Rejected by analyst',
  RESTRICT: 'Restrictions requested',
  REMEDIATE: 'Remediation requested',
  DEFER: 'Deferred for review',
};
function message(text, error = false) {
  const node = byId('policy-message');
  node.textContent = text;
  node.classList.toggle('error', error);
}
async function api(url, method = 'GET', body = null) {
  const options = { method };
  if (body !== null) {
    options.headers = { 'Content-Type': 'application/json' };
    options.body = JSON.stringify(body);
  }
  const response = await fetch(url, options);
  const value = await response.json();
  if (!response.ok) {
    const error = Error(value.error || value.message || 'Request failed');
    error.status = response.status;
    throw error;
  }
  return value;
}
function reviewLink(asset, className = 'btn-ot') {
  const button = textElement('button', 'Manual decision', className);
  button.type = 'button';
  button.onclick = () => openManualReview(asset.id);
  return button;
}
async function evaluateAsset(asset, button) {
  button.disabled = true;
  try {
    message('Evaluating asset rules…');
    await api(`/api/policy/check/${asset.id}`, 'POST');
    await load();
  } catch (e) {
    message(e.message, true);
  } finally {
    button.disabled = false;
  }
}
function showAsset(asset, scroll = true) {
  selectedAssetId = asset.id;
  const r = result(asset),
    d = decision(asset),
    checks = Array.isArray(r.checks) ? r.checks : [];
  byId('detail-title').textContent = 'Rule Evidence · ' + (asset.product || 'Unknown device');
  const box = byId('policy-detail');
  box.replaceChildren();
  const header = textElement('div', '', 'policy-detail-header'),
    identity = textElement('div', '');
  identity.append(
    textElement('h3', `${asset.vendor || 'Unknown'} ${asset.product || 'device'}`),
    textElement(
      'div',
      `${asset.ip || 'Unknown'}:${asset.port || '—'} · ${asset.service || 'Unknown service'} · ${asset.status_label || asset.status || 'Unknown status'}`,
      'policy-sub policy-mono',
    ),
  );
  const badges = textElement('div', '', 'policy-detail-badges');
  badges.append(
    badge(decisionStyle[d]),
    badge([r.priority || 'REVIEW', r.priority === 'URGENT' ? 'red' : 'muted', 'flag']),
  );
  header.append(identity, badges);
  box.append(
    header,
    textElement(
      'p',
      r.explanation || 'No stored rule result. Evaluate this asset to begin.',
      'policy-sub',
    ),
  );
  const grid = textElement('div', '', 'policy-check-grid');
  for (const check of checks) {
    const item = textElement('article', '', 'policy-check'),
      head = textElement('div', '', 'policy-check-head');
    head.append(
      textElement('h4', check.rule_name || 'Unnamed rule'),
      badge(checkStyle[check.status] || checkStyle.UNKNOWN),
    );
    item.append(head, textElement('p', check.reason || 'Evidence is unavailable.'));
    if ((check.status === 'FAIL' || check.status === 'UNKNOWN') && check.action) {
      const action = textElement('div', '', 'policy-next-step');
      action.append(textElement('strong', 'NEXT STEP'), textElement('span', check.action));
      item.append(action);
    }
    if (check.policy_source)
      item.append(
        textElement(
          'div',
          'Reference: ' + check.policy_source.replace(/Â§/g, '§'),
          'policy-sub policy-mono',
        ),
      );
    grid.append(item);
  }
  box.append(grid);
  if (!checks.length)
    box.append(textElement('p', 'No rule evidence is available yet.', 'policy-sub'));
  const saved = asset.analyst_review;
  if (saved) {
    const record = textElement('div', '', 'policy-next-step');
    record.append(
      textElement('strong', 'LATEST ANALYST DECISION'),
      textElement('div', `${analystLabels[saved.analyst_decision]} · ${saved.reviewer}`),
      textElement('p', saved.rationale),
      textElement(
        'div',
        saved.needs_revalidation
          ? 'Evidence changed — review this decision again.'
          : 'Decision matches the current policy evidence.',
        'policy-sub',
      ),
    );
    box.append(record);
  }
  const footer = textElement('div', '', 'policy-detail-footer');
  footer.append(
    textElement('div', 'Review each applicable rule and its supporting evidence.', 'policy-sub'),
    reviewLink(asset, 'btn-ot'),
  );
  box.append(footer);
  const selectedButton = byId('check-selected');
  selectedButton.hidden = false;
  selectedButton.onclick = () => evaluateAsset(asset, selectedButton);
  for (const row of byId('policy-rows').children)
    row.classList.toggle('selected-row', String(row.dataset.assetId) === String(asset.id));
  if (scroll)
    requestAnimationFrame(() => {
      const panel = byId('policy-evidence-panel');
      panel.scrollIntoView({
        behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches
          ? 'instant'
          : 'smooth',
        block: 'start',
      });
      panel.focus({ preventScroll: true });
    });
}
function render() {
  const rows = byId('policy-rows');
  rows.replaceChildren();
  const search = byId('policy-search').value.trim().toLowerCase();
  const order = { URGENT: 0, HIGH: 1, REVIEW: 2, ROUTINE: 3 };
  const filtered = [...policyAssets]
    .filter(
      (a) =>
        (!currentDecision || decision(a) === currentDecision) &&
        `${a.vendor || ''} ${a.product || ''} ${a.ip || ''} ${a.service || ''}`
          .toLowerCase()
          .includes(search),
    )
    .sort(
      (a, b) =>
        (order[result(a).priority] ?? 2) - (order[result(b).priority] ?? 2) ||
        (b.criticality || 0) - (a.criticality || 0),
    );
  byId('queue-count').textContent = `${filtered.length} of ${policyAssets.length} assets`;
  for (const asset of filtered) {
    const r = result(asset),
      d = decision(asset),
      tr = document.createElement('tr');
    tr.dataset.assetId = asset.id;
    if (asset.id === selectedAssetId) tr.classList.add('selected-row');
    const assetCell = document.createElement('td');
    assetCell.append(
      textElement('div', asset.vendor || 'Unknown vendor', 'policy-asset-name'),
      textElement('div', asset.product || 'Unknown product', 'policy-sub'),
      textElement('div', `${asset.ip || 'Unknown'}:${asset.port || '—'}`, 'policy-sub policy-mono'),
    );
    tr.append(assetCell);
    const state = document.createElement('td');
    state.append(
      badge([
        asset.status_label || asset.status || 'Unknown',
        asset.status === 'ACTIVE' ? 'green' : 'muted',
        asset.status === 'ACTIVE' ? 'broadcast' : 'pause-circle',
      ]),
    );
    state.title = asset.status_reason || '';
    tr.append(state);
    const zone = document.createElement('td');
    zone.append(
      textElement('div', asset.zone || 'Unknown', 'policy-mono'),
      textElement('div', asset.service || 'Unknown service', 'policy-sub'),
    );
    tr.append(zone);
    const verdict = document.createElement('td');
    verdict.append(badge(decisionStyle[d]));
    tr.append(verdict);
    const evidence = document.createElement('td'),
      counts = ruleCounts(r);
    evidence.append(
      textElement('div', `${counts.fail} failed`, 'policy-mono'),
      textElement('div', `${counts.missing} missing evidence`, 'policy-sub'),
      textElement(
        'div',
        `${counts.pass} passed · ${counts.notApplicable} not applicable`,
        'policy-sub',
      ),
    );
    tr.append(evidence);
    const human = document.createElement('td'),
      review = asset.analyst_review;
    if (review) {
      human.append(
        textElement(
          'div',
          analystLabels[review.analyst_decision] || review.analyst_decision,
          'policy-mono',
        ),
        textElement('div', review.reviewer, 'policy-sub'),
        textElement(
          'div',
          review.needs_revalidation
            ? 'Evidence changed — review again'
            : 'Matches current evidence',
          'policy-sub',
        ),
      );
    } else human.append(textElement('div', 'Not reviewed', 'policy-sub'));
    tr.append(human);

    const actions = document.createElement('td');
    actions.append(
      badge([
        r.priority || 'REVIEW',
        r.priority === 'URGENT' ? 'red' : r.priority === 'HIGH' ? 'orange' : 'muted',
        'flag',
      ]),
    );
    const buttons = textElement('div', '', 'policy-row-actions'),
      detail = textElement('button', 'View evidence', 'btn-ot'),
      check = textElement('button', 'Evaluate', 'btn-ot policy-secondary');
    detail.onclick = () => showAsset(asset);
    check.onclick = () => evaluateAsset(asset, check);
    buttons.append(detail, check, reviewLink(asset));
    actions.append(buttons);
    tr.append(actions);
    rows.append(tr);
  }
  if (!filtered.length) {
    const tr = document.createElement('tr'),
      td = textElement(
        'td',
        policyAssets.length
          ? 'No assets match your search or decision filter.'
          : 'No assets available. Start monitoring to discover assets.',
        'text-center py-4 policy-sub',
      );
    td.colSpan = 7;
    tr.append(td);
    rows.append(tr);
  }
}
async function load() {
  if (loadingPolicy) return;
  loadingPolicy = true;
  try {
    const data = await api('/api/policy/assets');
    if (!Array.isArray(data)) throw Error('Unexpected policy response');
    policyAssets = data;
    byId('total').textContent = policyAssets.length;
    byId('compliant').textContent = policyAssets.filter((a) => decision(a) === 'APPROVE').length;
    byId('failed').textContent = policyAssets.filter((a) =>
      ['RESTRICT', 'REMEDIATE'].includes(decision(a)),
    ).length;
    byId('review').textContent = policyAssets.filter((a) => decision(a) === 'NEEDS_REVIEW').length;
    render();
    const selected = policyAssets.find((a) => a.id === selectedAssetId);
    if (selected) showAsset(selected, false);
    message(
      'System findings are automatic · analyst decisions are recorded separately · review changed evidence again.',
    );
  } catch (e) {
    message(`Results unavailable: ${e.message}. Previously loaded results are retained.`, true);
  } finally {
    loadingPolicy = false;
  }
}
for (const button of byId('decision-filters').querySelectorAll('button'))
  button.onclick = () => {
    currentDecision = button.dataset.decision;
    for (const filter of byId('decision-filters').querySelectorAll('button')) {
      const active = filter === button;
      filter.classList.toggle('active', active);
      filter.setAttribute('aria-pressed', String(active));
    }
    render();
  };
byId('policy-search').oninput = render;
byId('refresh').onclick = load;
byId('check-all').onclick = async () => {
  const button = byId('check-all');
  button.disabled = true;
  message('Evaluating plant rules…');
  try {
    await api('/api/policy/check/all', 'POST');
    await load();
  } catch (e) {
    message(e.message, true);
  } finally {
    button.disabled = false;
  }
};

let manualReview = null,
  savingManual = false;
function updateAcknowledgment() {
  const required =
    manualReview &&
    byId('analyst-choice').value === 'APPROVE' &&
    manualReview.assessment.decision !== 'APPROVE';
  byId('analyst-ack-wrap').hidden = !required;
  byId('analyst-ack').required = Boolean(required);
}
async function populateManualReview(id) {
  const data = await api(`/api/policy/review/${id}`);
  manualReview = data;
  byId('analyst-asset').textContent =
    `${data.asset.vendor || 'Unknown'} ${data.asset.product || ''} · ${data.asset.ip}:${data.asset.port}`;
  const counts = ruleCounts(data.assessment);
  byId('analyst-system').textContent =
    `System recommendation: ${data.assessment.decision} · ${counts.fail} failed · ${counts.missing} missing evidence · ${counts.pass} passed`;
  const history = byId('analyst-history');
  history.replaceChildren();
  for (const review of data.history) {
    history.append(
      textElement(
        'div',
        `${analystLabels[review.analyst_decision]} · ${review.reviewer} · ${new Date(review.decided_at).toLocaleString()}${review.needs_revalidation ? ' · Evidence changed' : ''}
${review.rationale}`,
        'review-history',
      ),
    );
  }
  if (!data.history.length)
    history.append(textElement('p', 'No analyst decisions recorded yet.', 'policy-sub'));
  updateAcknowledgment();
}
async function openManualReview(id) {
  if (savingManual) return;
  byId('analyst-form').reset();
  byId('analyst-message').textContent = 'Loading current assessment…';
  const dialog = byId('analyst-dialog');
  if (!dialog.open) dialog.showModal();
  byId('analyst-save').disabled = true;
  try {
    await populateManualReview(id);
    byId('analyst-message').textContent = 'Review the findings, then record your decision.';
    byId('analyst-save').disabled = false;
    byId('analyst-name').focus();
  } catch (e) {
    manualReview = null;
    byId('analyst-message').textContent = e.message;
  }
}
byId('analyst-choice').onchange = updateAcknowledgment;
byId('analyst-cancel').onclick = () => {
  if (!savingManual) byId('analyst-dialog').close();
};
byId('analyst-dialog').addEventListener('cancel', (event) => {
  if (savingManual) event.preventDefault();
});
byId('analyst-form').onsubmit = async (event) => {
  event.preventDefault();
  if (savingManual || !manualReview || !byId('analyst-form').reportValidity()) return;
  savingManual = true;
  byId('analyst-save').disabled = true;
  byId('analyst-cancel').disabled = true;
  const id = manualReview.asset.id;
  try {
    await api(`/api/policy/review/${id}`, 'POST', {
      decision: byId('analyst-choice').value,
      reviewer: byId('analyst-name').value.trim(),
      rationale: byId('analyst-reason').value.trim(),
      acknowledge_findings: byId('analyst-ack').checked,
      assessment_fingerprint: manualReview.assessment_fingerprint,
    });
    byId('analyst-dialog').close();
    await load();
    message('Analyst decision saved. Automatic findings remain visible.');
  } catch (e) {
    byId('analyst-message').textContent = e.message;
    if (e.status === 409) {
      await populateManualReview(id);
      byId('analyst-ack').checked = false;
      byId('analyst-message').textContent =
        'Evidence changed. Review the updated recommendation and save again.';
    }
  } finally {
    savingManual = false;
    byId('analyst-save').disabled = false;
    byId('analyst-cancel').disabled = false;
  }
};

load();
setInterval(() => {
  if (!document.hidden) load();
}, 15000);
CaveOT.onScanState((running, changed) => {
  if (changed) load();
});
