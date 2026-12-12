const path = require('path');
// Exercise refresh and failure recovery without a browser or database writes.
const assert = require('assert');
const fs = require('fs');
const vm = require('vm');

const elements = new Map();
function element(id) {
  if (!elements.has(id)) {
    const node = { id, value: '', textContent: '', checked: false, disabled: false, style: {} };
    let html = '';
    Object.defineProperty(node, 'innerHTML', {
      get: () => html,
      set(value) {
        html = value;
        if (id !== 'rm-rec-tbody') return;
        for (const key of elements.keys()) {
          if (key.startsWith('decision-note-') || key.startsWith('detail-')) elements.delete(key);
        }
        for (const match of value.matchAll(/id="(decision-note-\d+|detail-\d+)"/g)) {
          element(match[1]).style.display = match[1].startsWith('detail-') ? 'none' : '';
        }
      },
    });
    node.querySelectorAll = (selector) =>
      [...elements.values()].filter((item) =>
        item.id.startsWith(selector.startsWith('textarea') ? 'decision-note-' : 'detail-'),
      );
    elements.set(id, node);
  }
  return elements.get(id);
}
const timers = new Map();
let timerId = 0;
let handler;
let statusRequests = 0;
const fixture = {
  id: 42,
  asset_id: 1,
  cve_id: 'CVE-2020-0001',
  vendor: 'Test',
  product: 'Fixture',
  recommendation: 'Review evidence',
  status: 'PENDING',
  gatekeeper_verdict: 'ALLOW',
  gatekeeper_reasons: [],
  evidence_fingerprint: 'current',
};
const reply = (data, ok = true) => ({ ok, headers: { get: () => null }, json: async () => data });
const context = {
  document: {
    hidden: false,
    getElementById: element,
    querySelectorAll: () => [...elements.values()].filter((n) => n.id.startsWith('decision-note-')),
  },
  window: { location: { search: '' } },
  URLSearchParams,
  CaveOT: { onScanState() {}, pollWhenChanged() {}, pauseRefreshWhile() {} },
  console: { error() {} },
  escapeHtml: (value) =>
    String(value ?? '')
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;'),
  tierBadge: () => '',
  alert: (message) => {
    throw Error('Unexpected alert: ' + message);
  },
  setInterval(fn) {
    timers.set(++timerId, fn);
    return timerId;
  },
  clearInterval(id) {
    timers.delete(id);
  },
  setTimeout() {},
  fetch: (url, options) => handler(url, options),
};
handler = async (url) => {
  if (url.includes('/generate/status')) {
    statusRequests++;
    return reply({ running: true, completed: 0, total: 1, errors: [] });
  }
  return reply(url.includes('candidates') ? [] : [fixture]);
};
vm.createContext(context);
// Shared device-label helpers that base.html loads before every page script.
vm.runInContext(
  fs.readFileSync(path.join(__dirname, '../../Dashboard/static/pages/device_names.js'), 'utf8'),
  context,
);
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), context);

(async () => {
  await new Promise(setImmediate);
  assert.equal(statusRequests, 1, 'Page load must resume existing generation');
  assert.equal(element('rm-generate-all-btn').disabled, true);

  await context.loadRecommendations();
  element('decision-note-42').value = 'Unsaved analyst rationale';
  element('detail-42').style.display = 'table-row';
  await context.loadRecommendations();
  assert.equal(element('decision-note-42').value, 'Unsaved analyst rationale');
  assert.equal(element('detail-42').style.display, 'table-row');

  handler = async () => reply({ error: '<script>failure</script>' }, false);
  await context.loadCandidates();
  assert.equal(element('rm-candidates-loading').style.display, 'none');
  assert.equal(element('rm-candidates-wrap').style.display, 'block');
  assert(element('rm-candidates-tbody').innerHTML.includes('&lt;script&gt;'));
  assert(!element('rm-candidates-tbody').innerHTML.includes('<script>'));

  handler = async () => reply({ success: false, message: 'Request rejected' }, false);
  await context.generateAll();
  assert.equal(element('rm-generate-all-btn').disabled, false);
  assert(element('rm-progress-status').textContent.includes('Request rejected'));

  handler = async () => {
    throw Error('Disconnected');
  };
  await context.generateAll();
  assert.equal(element('rm-generate-all-btn').disabled, false);
  assert(element('rm-progress-status').textContent.includes('Disconnected'));

  context.startPollTimer();
  const callback = [...timers.values()].at(-1);
  element('rm-generate-all-btn').disabled = true;
  await callback();
  assert.equal(element('rm-generate-all-btn').disabled, false);
  assert(element('rm-progress-status').textContent.includes('Generation status unavailable'));
  assert.equal(vm.runInContext('rmPollTimer', context), null);
  console.log('Draft retention, reload recovery and request/poll failure recovery passed.');
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
