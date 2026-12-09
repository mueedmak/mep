const vm = require('vm'),
  assert = require('assert');
const { loadTemplate } = require('./template_source');
const html = loadTemplate(process.argv[2]);
const source = html.slice(
  html.indexOf('async function decide('),
  html.indexOf('async function loadCandidates('),
);
let sent;
let refreshed = false;
const context = {
  document: { getElementById: () => ({ value: 'Reviewed evidence and maintenance window.' }) },
  fetch: async (url, options) => {
    sent = { url, options };
    return { json: async () => ({ success: true }) };
  },
  loadRecommendations() {
    refreshed = true;
  },
  alert() {},
};
vm.createContext(context);
vm.runInContext(source, context);
(async () => {
  await context.decide(42, 'approve', { disabled: false });
  assert.equal(sent.url, '/api/remediation/42/approve');
  assert.equal(sent.options.headers['Content-Type'], 'application/json');
  assert.equal(JSON.parse(sent.options.body).note, 'Reviewed evidence and maintenance window.');
  assert(refreshed, 'A successful decision must refresh recommendations');
  assert(html.includes('escapeHtml(r)'));
  console.log('Remediation decisions submit a JSON rationale and escape review evidence.');
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
