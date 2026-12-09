// Pipeline page behavior; shared helpers are provided by base.js.
let running = false;

function clearTerminal() {
  document.getElementById('terminal').innerHTML = '<span class="t-info">$ _</span>';
}

function termPrint(line, cls = '') {
  const t = document.getElementById('terminal');
  const span = document.createElement('span');
  if (cls) span.className = cls;

  // Color coding
  if (line.startsWith('▶')) {
    span.className = 't-info';
  } else if (line.startsWith('✓') || line.includes('complete') || line.includes('SUCCESS')) {
    span.className = 't-ok';
  } else if (line.includes('ERROR') || line.includes('error') || line.includes('Traceback')) {
    span.className = 't-error';
  } else if (line.includes('WARNING') || line.includes('warn')) {
    span.className = 't-warn';
  } else if (line.startsWith('[stderr]')) {
    span.className = 't-warn';
  }

  span.textContent = line;
  t.appendChild(span);
  t.appendChild(document.createElement('br'));
  t.scrollTop = t.scrollHeight;
}

function setStepState(n, state) {
  const step = document.getElementById(`step-${n}`);
  const status = document.getElementById(`ss-${n}`);
  step.className = 'pipeline-step ' + state;
  if (state === 'running') {
    status.innerHTML = '<div class="ot-spinner"></div>';
  } else if (state === 'done') {
    status.innerHTML = '<i class="bi bi-check-circle-fill" style="color:var(--accent-green)"></i>';
  } else if (state === 'error') {
    status.innerHTML = '<i class="bi bi-x-circle-fill" style="color:var(--accent-red)"></i>';
  } else {
    status.innerHTML = '';
  }
}

async function runPipeline() {
  if (running) return;
  running = true;

  const btn = document.getElementById('run-btn');
  btn.disabled = true;
  btn.innerHTML =
    '<div class="ot-spinner" style="display:inline-block;margin-right:8px"></div> RUNNING...';
  document.getElementById('terminal-status').textContent = 'RUNNING';
  document.getElementById('terminal-status').style.color = 'var(--accent-cyan)';

  // Steps 1-3 run on VM automatically — show as info, only animate step 4
  [1, 2, 3].forEach((n) => setStepState(n, 'done'));
  setStepState(4, 'running');

  clearTerminal();
  termPrint('CAVE-OT Database Sync Starting...', 't-info');
  termPrint('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━', 't-info');
  termPrint('Steps 1-3 run automatically on the Ubuntu VM.', '');
  termPrint('Syncing latest results from shared folder...', 't-info');

  try {
    const r = await fetch('/api/pipeline/run', { method: 'POST' });
    const data = await r.json();

    setStepState(4, data.success ? 'done' : 'error');

    (data.output || []).forEach((line) => termPrint(line));

    if (data.success) {
      termPrint('', '');
      termPrint('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━', 't-ok');
      termPrint('✓ PIPELINE COMPLETE — Database updated', 't-ok');
      document.getElementById('terminal-status').textContent = 'COMPLETE';
      document.getElementById('terminal-status').style.color = 'var(--accent-green)';
      loadPostRunSummary();
    } else {
      termPrint('✗ PIPELINE FAILED', 't-error');
      document.getElementById('terminal-status').textContent = 'FAILED';
      document.getElementById('terminal-status').style.color = 'var(--accent-red)';
    }
  } catch (e) {
    termPrint('✗ Request failed: ' + e.message, 't-error');
    [1, 2, 3, 4].forEach((n) => setStepState(n, 'error'));
    document.getElementById('terminal-status').textContent = 'ERROR';
    document.getElementById('terminal-status').style.color = 'var(--accent-red)';
  }

  btn.disabled = false;
  btn.innerHTML = '<i class="bi bi-arrow-repeat"></i> SYNC DATABASE';
  running = false;
}

async function loadPostRunSummary() {
  const r = await fetch('/api/summary');
  const d = await r.json();
  document.getElementById('post-run-summary').style.display = 'block';
  document.getElementById('post-run-stats').innerHTML = [
    { label: 'Total Assets', val: d.total_assets, color: 'cyan' },
    { label: 'Active Assets', val: d.active_assets, color: 'green' },
    { label: 'Total CVEs', val: d.total_cves, color: 'orange' },
    { label: 'Critical CVEs', val: d.critical_cves, color: 'red' },
  ]
    .map(
      (s) => `
        <div class="col-6 col-md-3">
            <div class="stat-card ${s.color}">
                <div class="stat-label">${s.label}</div>
                <div class="stat-value ${s.color}">${s.val}</div>
            </div>
        </div>
    `,
    )
    .join('');
}
