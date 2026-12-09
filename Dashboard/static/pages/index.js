// Index page behavior; shared helpers are provided by base.js.
window.CaveOT = window.CaveOT || {};

let dashRefreshTimer = null;

// Smooth count-up for the stat card numbers instead of an instant jump.
function countUp(el, target, durationMs = 800) {
  const start = 0;
  const startTime = performance.now();
  const isInt = Number.isInteger(target);
  function tick(now) {
    const t = Math.min(1, (now - startTime) / durationMs);
    const eased = 1 - Math.pow(1 - t, 3); // easeOutCubic
    const val = start + (target - start) * eased;
    el.textContent = isInt ? Math.round(val) : val.toFixed(1);
    if (t < 1) requestAnimationFrame(tick);
    else el.textContent = target;
  }
  requestAnimationFrame(tick);
}

loadSummary();
loadCharts();
loadTopCVEs();
CaveOT.onScanState((running, changed) => {
  if (changed) {
    loadSummary();
    loadCharts();
    loadTopCVEs();
  }
});

async function loadSummary() {
  const r = await fetch('/api/summary');
  const d = await r.json();
  countUp(document.getElementById('s-total-assets'), d.total_assets);
  document.getElementById('s-active-assets').textContent = d.monitoring_running
    ? `${d.active_assets} recently observed`
    : 'Not monitored — saved scan';
  countUp(document.getElementById('s-critical'), d.critical_cves);
  document.getElementById('s-high').textContent =
    `${d.high_cves} high · potential matches included`;
  countUp(document.getElementById('s-total-cves'), d.total_cves);
  const kevEl = document.getElementById('s-kev');
  kevEl.textContent =
    d.kev_cves > 0
      ? `${d.confirmed_cves} confirmed · ${d.potential_cves} potential · ${d.kev_cves} KEV entries`
      : `${d.confirmed_cves} confirmed · ${d.potential_cves} potential`;
  kevEl.style.color = d.kev_cves > 0 ? 'var(--accent-red)' : '';
  kevEl.style.fontWeight = d.kev_cves > 0 ? '700' : '';

  const kevListEl = document.getElementById('s-kev-list');
  document.getElementById('s-kev-details').hidden = !(d.kev_details || []).length;
  kevListEl.innerHTML = (d.kev_details || [])
    .map(
      (k) => `
        <div style="font-family:'Share Tech Mono',monospace;font-size:10px;margin-top:2px">
            <a href="https://nvd.nist.gov/vuln/detail/${escapeHtml(k.cve_id)}" target="_blank"
               style="color:var(--accent-red);text-decoration:none" onmouseover="this.style.textDecoration='underline'" onmouseout="this.style.textDecoration='none'">${escapeHtml(k.cve_id)}</a>
            <span style="color:var(--text-muted)"> — ${escapeHtml(k.vendor)} ${escapeHtml(k.product)} (${escapeHtml(k.ip)})</span>
        </div>
    `,
    )
    .join('');

  countUp(document.getElementById('s-alerts'), d.total_alerts);
  document.getElementById('s-attacks').textContent =
    `${d.active_attacks} ${d.monitoring_running ? 'recorded signature matches' : 'saved signature matches'}`;
  countUp(document.getElementById('s-anomalous'), d.anomalous_assets);
}

function destroyChart(canvasId) {
  const existing = Chart.getChart(canvasId);
  if (existing) existing.destroy();
}

// Speedometer-style reveal: bars snap straight to a peak past their real
// value (like a needle sweeping to redline on startup), hold for a beat,
// then ease smoothly back down to the true reading.
function buildSweepingBarChart(
  canvasId,
  labels,
  realDatasets,
  chartOptions,
  peakScale = 1.4,
  holdMs = 180,
  settleMs = 1200,
) {
  const peakDatasets = realDatasets.map((ds) => ({
    ...ds,
    data: ds.data.map((v) => (typeof v === 'number' ? v * peakScale : v)),
  }));
  const chart = new Chart(document.getElementById(canvasId), {
    type: 'bar',
    data: { labels, datasets: peakDatasets },
    options: { ...chartOptions, animation: false },
  });
  setTimeout(() => {
    chart.data.datasets = realDatasets;
    chart.options.animation = { duration: settleMs, easing: 'easeOutCubic' };
    chart.update();
  }, holdMs);
  return chart;
}

async function loadCharts() {
  ['chart-cves-per-device', 'chart-risk-donut', 'chart-cvss', 'chart-zone'].forEach(destroyChart);

  // CVEs per device
  const r1 = await fetch('/api/charts/cves_per_device');
  const devData = await r1.json();
  const labels = devData.map((d) => {
    const parts = d.device.split(' ');
    return parts.slice(-2).join(' ');
  });
  buildSweepingBarChart(
    'chart-cves-per-device',
    labels,
    [
      {
        label: 'Critical',
        data: devData.map((d) => d.critical),
        backgroundColor: 'rgba(255,51,85,0.8)',
        borderColor: '#ff3355',
        borderWidth: 1,
      },
      {
        label: 'High',
        data: devData.map((d) => d.high),
        backgroundColor: 'rgba(255,140,0,0.8)',
        borderColor: '#ff8c00',
        borderWidth: 1,
      },
      {
        label: 'Medium',
        data: devData.map((d) => d.medium),
        backgroundColor: 'rgba(255,215,0,0.7)',
        borderColor: '#ffd700',
        borderWidth: 1,
      },
      {
        label: 'Low',
        data: devData.map((d) => d.low),
        backgroundColor: 'rgba(0,255,136,0.6)',
        borderColor: '#00ff88',
        borderWidth: 1,
      },
    ],
    {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { position: 'top', labels: { boxWidth: 10, padding: 12 } } },
      scales: {
        x: { stacked: true, grid: { color: 'rgba(26,58,80,0.5)' }, ticks: { maxRotation: 30 } },
        y: { stacked: true, grid: { color: 'rgba(26,58,80,0.5)' }, beginAtZero: true },
      },
    },
  );

  // Risk donut — a slow, deliberate sweep-in rather than the default snap
  const r2 = await fetch('/api/charts/risk_distribution');
  const riskData = await r2.json();
  const tierColors = { CRITICAL: '#ff3355', HIGH: '#ff8c00', MEDIUM: '#ffd700', LOW: '#00ff88' };
  new Chart(document.getElementById('chart-risk-donut'), {
    type: 'doughnut',
    data: {
      labels: riskData.map((d) => d.tier),
      datasets: [
        {
          data: riskData.map((d) => d.count),
          backgroundColor: riskData.map((d) => tierColors[d.tier] + '99'),
          borderColor: riskData.map((d) => tierColors[d.tier]),
          borderWidth: 2,
          hoverOffset: 6,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: '65%',
      animation: { duration: 1300, easing: 'easeInOutCubic' },
      plugins: {
        legend: { position: 'right', labels: { boxWidth: 12, padding: 14 } },
      },
    },
  });

  // CVSS distribution
  const r3 = await fetch('/api/charts/cvss_distribution');
  const cvssData = await r3.json();
  const cvssColors = [
    'rgba(255,51,85,0.8)',
    'rgba(255,140,0,0.8)',
    'rgba(255,215,0,0.7)',
    'rgba(0,255,136,0.6)',
  ];
  buildSweepingBarChart(
    'chart-cvss',
    cvssData.map((d) => d.range),
    [
      {
        label: 'CVEs',
        data: cvssData.map((d) => d.count),
        backgroundColor: cvssColors,
        borderColor: cvssColors.map((c) =>
          c.replace('0.8', '1').replace('0.7', '1').replace('0.6', '1'),
        ),
        borderWidth: 1,
      },
    ],
    {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { grid: { color: 'rgba(26,58,80,0.5)' } },
        y: { grid: { color: 'rgba(26,58,80,0.5)' }, beginAtZero: true },
      },
    },
  );

  // Zone risk
  const r4 = await fetch('/api/charts/zone_risk');
  const zoneData = await r4.json();
  new Chart(document.getElementById('chart-zone'), {
    type: 'radar',
    data: {
      labels: ['Total CVEs', 'Avg Risk', 'Critical CVEs'],
      datasets: zoneData.map((z, i) => ({
        label: z.zone,
        data: [Math.min(z.total_cves / 2, 100), (z.avg_risk || 0) * 10, z.critical],
        borderColor: i === 0 ? '#ff8c00' : '#00d4ff',
        backgroundColor: i === 0 ? 'rgba(255,140,0,0.1)' : 'rgba(0,212,255,0.1)',
        borderWidth: 2,
        pointBackgroundColor: i === 0 ? '#ff8c00' : '#00d4ff',
      })),
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { position: 'top' },
        tooltip: {
          callbacks: {
            label: (context) => {
              const z = zoneData[context.datasetIndex];
              const values = [
                `${z.total_cves} CVEs`,
                `${z.avg_risk ?? 'Unavailable'} / 10 average priority`,
                `${z.critical} critical CVEs`,
              ];
              return `${z.zone}: ${values[context.dataIndex]}`;
            },
          },
        },
      },
      scales: {
        r: {
          grid: { color: 'rgba(26,58,80,0.8)' },
          angleLines: { color: 'rgba(26,58,80,0.8)' },
          pointLabels: { color: '#b7c9d8', font: { size: 16 } },
          ticks: { display: false },
        },
      },
    },
  });
}

async function loadTopCVEs() {
  const r = await fetch('/api/vulnerabilities?limit=10');
  const data = await r.json();
  document.getElementById('top-cves-loading').style.display = 'none';
  document.getElementById('top-cves-wrap').style.display = 'block';
  const tbody = document.getElementById('top-cves-body');
  if (!data.length) {
    tbody.innerHTML = `<tr><td colspan="8" class="text-center py-4" style="color:var(--text-muted);font-family:'Share Tech Mono',monospace;font-size:12px">NO DATA</td></tr>`;
    return;
  }
  tbody.innerHTML = data
    .map(
      (v) => `
        <tr>
            <td><span style="font-family:'Share Tech Mono',monospace;font-size:12px;color:var(--accent-cyan)">${escapeHtml(v.cve_id)}</span></td>
            <td>
                <div style="font-weight:600">${escapeHtml(v.vendor)}</div>
                <div style="font-size:11px;color:var(--text-muted)">${escapeHtml(v.product)} · ${escapeHtml(v.ip)}</div>
            </td>
            <td><span class="zone-${escapeHtml(v.zone)}">${escapeHtml(v.zone)}</span></td>
            <td><span style="font-family:'Share Tech Mono',monospace;color:${riskColor(v.cvss)}">${v.cvss}</span></td>
            <td><span style="font-family:'Share Tech Mono',monospace;font-size:12px">${(v.epss * 100).toFixed(2)}%</span></td>
            <td>${riskBar(v.risk_score)}</td>
            <td>${tierBadge(v.risk_tier)}</td>
            <td title="${escapeHtml(v.applicability_evidence || '')}">${escapeHtml(v.applicability || 'UNKNOWN')}</td>
        </tr>
    `,
    )
    .join('');
}
setInterval(() => {
  if (!document.hidden) {
    loadSummary();
    loadCharts();
    loadTopCVEs();
  }
}, 15000);
