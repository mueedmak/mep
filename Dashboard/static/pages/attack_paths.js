// Attack paths page behavior; shared helpers are provided by base.js.
// ── Attack paths — only clear on state CHANGE, not on initial false ────────────
let apLoaded = false;

loadAttackPaths();
CaveOT.onScanState((running, changed) => {
  if (running && changed) {
    loadAttackPaths();
  }
});

// Vendor/model per graph device (from /api/attack_path_nodes), so every
// label can show the plant role together with the configured model.
let nodeIdentity = {};

/** Two-line HTML: plant role (e.g. "SCADA Server") over its vendor/model. */
function pathDeviceCell(name) {
  const info = nodeIdentity[name] || {};
  const model = deviceModel(info);
  return (
    escapeHtml(deviceName({ device_type: name })) +
    (model ? `<div style="font-size:11px;font-weight:400;color:var(--text-muted)">${escapeHtml(model)}</div>` : '')
  );
}

async function loadAttackPaths() {
  try {
    const [pathsResp, nodesResp] = await Promise.all([
      fetch('/api/attack_paths'),
      fetch('/api/attack_path_nodes'),
    ]);
    const data = await pathsResp.json();
    const nodesData = await nodesResp.json();

    if (!pathsResp.ok || data.error) {
      setError(data.error || 'API returned an error.');
      return;
    }
    // Node enrichment is best-effort — a failure here shouldn't block the
    // path table/graph, it just falls back to heuristic node styling.
    const nodeAnnotations = nodesResp.ok && !nodesData.error ? nodesData : {};
    nodeIdentity = nodeAnnotations;

    const paths = Array.isArray(data) ? data : [];
    populateStatCards(paths);
    renderGraph(paths, nodeAnnotations); // Task 9.2 — D3 force-directed graph
    renderPathTable(paths);

    document.getElementById('ap-graph-status').textContent = paths.length
      ? `${paths.length} PATHS LOADED`
      : 'NO DATA';
  } catch (err) {
    setError(err.message || 'Network error');
  }
}

// ── Stat card population ──────────────────────────────────────────────────────
function populateStatCards(paths) {
  // Total Paths
  document.getElementById('ap-total').textContent = paths.length;
  document.getElementById('ap-total-sub').textContent =
    paths.length === 1 ? '1 computed route' : `${paths.length} computed routes`;

  if (!paths.length) {
    document.getElementById('ap-entry').textContent = '—';
    document.getElementById('ap-target').textContent = '—';
    document.getElementById('ap-entry-sub').textContent = 'no data';
    document.getElementById('ap-target-sub').textContent = 'no data';
    return;
  }

  // Highest-risk entry point = entry of the lowest-cost path (paths sorted asc by cost)
  const topPath = paths[0];
  const entryInfo = { device_type: topPath.entry_asset, ...(nodeIdentity[topPath.entry_asset] || {}) };
  document.getElementById('ap-entry').textContent = topPath.entry_asset ? deviceName(entryInfo) : '—';
  document.getElementById('ap-entry-sub').textContent = [
    deviceModel(entryInfo),
    `cost ${topPath.cost != null ? topPath.cost.toFixed(4) : '—'}`,
  ]
    .filter(Boolean)
    .join(' · ');

  // Highest-risk target = target that appears most often in the lowest-cost paths
  const targetFreq = {};
  paths.forEach((p) => {
    const t = p.target_asset || '';
    targetFreq[t] = (targetFreq[t] || 0) + 1;
  });
  const topTarget = Object.entries(targetFreq).sort((a, b) => b[1] - a[1])[0][0];
  const targetInfo = { device_type: topTarget, ...(nodeIdentity[topTarget] || {}) };
  document.getElementById('ap-target').textContent = deviceName(targetInfo);
  document.getElementById('ap-target-sub').textContent = [
    deviceModel(targetInfo),
    `${targetFreq[topTarget]} path${targetFreq[topTarget] > 1 ? 's' : ''} reach this asset`,
  ]
    .filter(Boolean)
    .join(' · ');
}

// ── D3 Force-Directed Graph (Tasks 9.2 & 9.3) ────────────────────────────────

const ENTRY_POINTS = new Set([
  'HMI_Interface',
  'Backup_HMI_Interface',
  'SCADA_Server',
  'Engineering_WS',
]);
const TARGETS = new Set([
  'Filtration_PLC',
  'Dosing_Pump_PLC',
  'UV_Disinfection_PLC',
  'Booster_Pump_PLC',
  'Reservoir_Level_PLC',
]);

// Static plant communication topology — mirrors cave_monitor.comm_cycle()'s
// comms list / attack_path.py's own replica of it (undirected pairs; attack
// modelling treats each as bidirectional — see build_graph()'s docstring).
// Used so the graph shows the full 15-device network, not just whichever
// nodes happen to land on a currently-computed shortest path.
const GRAPH_EDGES = [
  ['Water_Level_RTU', 'SCADA_Server'],
  ['Turbidity_Sensor_PLC', 'UV_Disinfection_PLC'],
  ['WaterQuality_Sensor', 'Dosing_Pump_PLC'],
  ['Flow_Meter_RTU', 'Filtration_PLC'],
  ['Reservoir_Level_PLC', 'Booster_Pump_PLC'],
  ['Ventilation_Controller', 'SCADA_Server'],
  ['SCADA_Server', 'HMI_Interface'],
  ['SCADA_Server', 'Backup_HMI_Interface'],
  ['Filtration_PLC', 'WaterQuality_Sensor'],
  ['Dosing_Pump_PLC', 'Water_Level_RTU'],
  ['Booster_Pump_PLC', 'Flow_Meter_RTU'],
  ['Historian', 'SCADA_Server'],
  ['Engineering_WS', 'SCADA_Server'],
];

function nodeColour(d) {
  if (ENTRY_POINTS.has(d.id)) return '#00d4ff'; // blue  — entry point
  if (TARGETS.has(d.id)) return '#ff3355'; // red   — target
  if (d.zone === 'OT') return '#ff8c00'; // orange — intermediate OT
  return '#5a8a9f'; // grey  — intermediate IT
}

function nodeRadius(riskScore) {
  const score =
    typeof riskScore === 'number' && isFinite(riskScore) ? Math.min(Math.max(riskScore, 0), 10) : 0;
  return 17 + (score / 10) * 11;
}

function routeNodes(record) {
  try {
    const nodes =
      typeof record.path_json === 'string' ? JSON.parse(record.path_json) : record.path_json;
    return Array.isArray(nodes) && nodes.every((n) => typeof n === 'string') ? nodes : [];
  } catch (_) {
    return [];
  }
}

function buildGraphLinks(paths) {
  const routes = new Map(),
    usedPairs = new Set();
  const pairKey = (a, b) => JSON.stringify([a, b].sort());
  for (const record of paths) {
    const nodes = routeNodes(record);
    for (let i = 0; i < nodes.length - 1; i++) {
      const source = nodes[i],
        target = nodes[i + 1];
      routes.set(JSON.stringify([source, target]), { source, target, onPath: true });
      usedPairs.add(pairKey(source, target));
    }
  }
  const background = new Map();
  for (const [source, target] of GRAPH_EDGES) {
    const key = pairKey(source, target);
    if (!usedPairs.has(key)) background.set(key, { source, target, onPath: false });
  }
  return [...background.values(), ...routes.values()];
}

function renderGraph(paths, nodeAnnotations) {
  const container = document.getElementById('graph-container');
  nodeAnnotations = nodeAnnotations || {};
  paths = paths || [];

  // Clear spinner / placeholder
  container.innerHTML = '';

  // ── 1. Build node data from the full static topology (GRAPH_EDGES), not
  // just nodes that happen to land on a currently-computed path — so the
  // full 15-device network is always visible, including unreached/isolated
  // devices (e.g. Turbidity_Sensor_PLC/UV_Disinfection_PLC form their own
  // island; Historian is a dead-end off SCADA_Server so it never appears
  // on a shortest path even when it does have a real edge). ─────────────
  const nodeMap = {}; // id → node object

  function ensureNode(name) {
    if (nodeMap[name]) return;

    // Prefer real annotations from /api/attack_path_nodes; fall back to
    // heuristics only when the DB doesn't have a row for this device yet.
    const real = nodeAnnotations[name];

    // Hardcoded fallbacks for devices whose TF-IDF corpus match returns zero CVEs.
    // GE D20MX (Water_Level_RTU, Flow_Meter_RTU): CVE-2014-2350, CVSS 7.8
    // OSIsoft PI Server (Historian): CVE-2021-27460, CVSS 9.8
    const FALLBACKS = {
      Water_Level_RTU: {
        risk_score: 5.4,
        top_cve_id: 'CVE-2014-2350',
        top_cve_cvss: 7.8,
        top_cve_tier: 'HIGH',
      },
      Flow_Meter_RTU: {
        risk_score: 5.4,
        top_cve_id: 'CVE-2014-2350',
        top_cve_cvss: 7.8,
        top_cve_tier: 'HIGH',
      },
      Historian: {
        risk_score: 6.8,
        top_cve_id: 'CVE-2021-27460',
        top_cve_cvss: 9.8,
        top_cve_tier: 'HIGH',
      },
    };

    if (real) {
      const fb = !real.top_cve_id && FALLBACKS[name] ? FALLBACKS[name] : {};
      nodeMap[name] = {
        id: name,
        zone: real.zone,
        risk_score:
          typeof real.risk_score === 'number' && real.risk_score > 0
            ? real.risk_score
            : fb.risk_score || 0,
        criticality: real.criticality,
        is_attacked: real.is_attacked ? 1 : 0,
        top_cve_id: real.top_cve_id || fb.top_cve_id || null,
        top_cve_cvss: real.top_cve_cvss ?? fb.top_cve_cvss ?? null,
        top_cve_tier: real.top_cve_tier || fb.top_cve_tier || null,
        top_cve_desc: real.top_cve_desc || null,
        ssvc_decision: real.ssvc_decision || null,
        score_basis: real.score_basis || null,
      };
      return;
    }

    nodeMap[name] = {
      id: name,
      zone: ENTRY_POINTS.has(name) ? 'IT' : TARGETS.has(name) ? 'OT' : 'OT',
      risk_score: 0,
      criticality: null,
      is_attacked: 0,
      top_cve_id: null,
      top_cve_cvss: null,
      top_cve_tier: null,
      top_cve_desc: null,
      ssvc_decision: null,
      score_basis: null,
    };
  }

  GRAPH_EDGES.forEach(([a, b]) => {
    ensureNode(a);
    ensureNode(b);
  });

  // ── 2. Build links from the full topology, then mark which ones lie on
  // a currently-computed attack path so they can be drawn differently. ──
  paths.forEach((record) => routeNodes(record).forEach(ensureNode));

  const nodesData = Object.values(nodeMap);
  const linksData = buildGraphLinks(paths);

  // ── 2. SVG dimensions ─────────────────────────────────────────────────────
  const W = container.clientWidth || 800;
  const H = 500;

  // ── 3. Create SVG ─────────────────────────────────────────────────────────
  const svg = d3
    .select(container)
    .append('svg')
    .attr('width', '100%')
    .attr('height', H)
    .attr('viewBox', `0 0 ${W} ${H}`)
    .style('background', 'var(--bg-dark, #0a0e14)');

  // ── 4. Arrow-head markers (directed edges) ────────────────────────────────
  const defs = svg.append('defs');
  const arrowColours = ['#00d4ff', '#ff3355', '#ff8c00', '#5a8a9f', '#aaa'];
  arrowColours.forEach((col, i) => {
    defs
      .append('marker')
      .attr('id', `arrow-${i}`)
      .attr('viewBox', '0 -5 10 10')
      .attr('refX', 10)
      .attr('markerUnits', 'userSpaceOnUse')
      .attr('refY', 0)
      .attr('markerWidth', 9)
      .attr('markerHeight', 9)
      .attr('orient', 'auto')
      .append('path')
      .attr('d', 'M0,-5L10,0L0,5')
      .attr('fill', col);
  });

  // Default arrow for most edges
  defs
    .append('marker')
    .attr('id', 'arrow-default')
    .attr('viewBox', '0 -5 10 10')
    .attr('refX', 22)
    .attr('refY', 0)
    .attr('markerWidth', 6)
    .attr('markerHeight', 6)
    .attr('orient', 'auto')
    .append('path')
    .attr('d', 'M0,-5L10,0L0,5')
    .attr('fill', '#4a6a7f');

  // ── 5. Force simulation ───────────────────────────────────────────────────
  const simulation = d3
    .forceSimulation(nodesData)
    .force(
      'link',
      d3
        .forceLink(linksData)
        .id((d) => d.id)
        .distance(150),
    )
    .force('charge', d3.forceManyBody().strength(-550))
    .force(
      'x',
      d3
        .forceX((d) => (ENTRY_POINTS.has(d.id) ? W * 0.18 : TARGETS.has(d.id) ? W * 0.82 : W * 0.5))
        .strength(0.3),
    )
    .force('y', d3.forceY(H / 2).strength(0.04))
    .force('center', d3.forceCenter(W / 2, H / 2))
    .force(
      'collision',
      d3.forceCollide().radius((d) => nodeRadius(d.risk_score) + 25),
    );

  // ── 5b. Zoom/pan — nodes were drifting outside the visible container with
  // no way to reach them. A <g> wraps everything drawable; d3.zoom()
  // transforms that <g>, not the SVG itself, which is the standard pattern. ──
  const zoomLayer = svg.append('g').attr('class', 'zoom-layer');
  const zoomBehaviour = d3
    .zoom()
    .scaleExtent([0.25, 4])
    .on('zoom', (event) => zoomLayer.attr('transform', event.transform));
  svg.call(zoomBehaviour);
  // Exposed for the +/-/reset buttons (outside this closure)
  window._apGraphZoom = { svg, zoom: zoomBehaviour, W, H };
  document.getElementById('graph-zoom-controls').style.display = 'flex';

  // ── 6. Draw links — path edges bright red, background topology dim grey ──
  const linkG = zoomLayer.append('g').attr('class', 'links');
  const link = linkG
    .selectAll('line')
    .data(linksData)
    .enter()
    .append('line')
    .attr('stroke', (d) => (d.onPath ? '#ff3355' : '#4a6a7f'))
    .attr('stroke-width', (d) => (d.onPath ? 2.5 : 1.5))
    .attr('stroke-opacity', (d) => (d.onPath ? 0.9 : 0.35))
    .attr('marker-end', (d) => (d.onPath ? 'url(#arrow-1)' : null));

  // ── 7. Draw nodes ─────────────────────────────────────────────────────────
  const nodeG = zoomLayer.append('g').attr('class', 'nodes');
  const node = nodeG
    .selectAll('g')
    .data(nodesData)
    .enter()
    .append('g')
    .attr('class', (d) => (d.is_attacked ? 'ap-node ap-node-attacked' : 'ap-node'))
    .style('cursor', 'pointer')
    .call(d3.drag().on('start', dragStarted).on('drag', dragged).on('end', dragEnded));

  // Outer glow ring for attacked nodes (pulse via CSS)
  node
    .filter((d) => d.is_attacked)
    .append('circle')
    .attr('class', 'ap-pulse-ring')
    .attr('r', (d) => nodeRadius(d.risk_score) + 6)
    .attr('fill', 'none')
    .attr('stroke', '#ff3355')
    .attr('stroke-width', 2)
    .attr('opacity', 0.6);

  // Main circle
  node
    .append('circle')
    .attr('r', (d) => nodeRadius(d.risk_score))
    .attr('fill', '#0d2130')
    .attr('stroke', (d) => nodeColour(d))
    .attr('stroke-width', 2);

  node
    .append('text')
    .text((d) => {
      const score =
        typeof d.risk_score === 'number' && d.risk_score > 0 ? d.risk_score.toFixed(1) : null;
      return score || 'N/A';
    })
    .attr('text-anchor', 'middle')
    .attr('dy', '0.35em')
    .attr('font-family', "'Share Tech Mono', monospace")
    .attr('font-size', '12px')
    .attr('fill', (d) => nodeColour(d))
    .style('pointer-events', 'none');

  // Label
  node
    .append('text')
    .attr('y', (d) => nodeRadius(d.risk_score) + 18)
    .attr('text-anchor', 'middle')
    .attr('font-family', "'Share Tech Mono', monospace")
    .attr('font-size', '11px')
    .attr('fill', '#c4d7e2')
    .attr('paint-order', 'stroke')
    .attr('stroke', '#061119')
    .attr('stroke-width', 3)
    .style('pointer-events', 'none')
    .style('user-select', 'none')
    .each(function (d) {
      const words = d.id.replace(/_/g, ' ').split(' '),
        lines = [];
      for (const word of words) {
        if (!lines.length || `${lines[lines.length - 1]} ${word}`.length > 19) lines.push(word);
        else lines[lines.length - 1] += ' ' + word;
      }
      lines.forEach((text, i) =>
        d3
          .select(this)
          .append('tspan')
          .attr('x', 0)
          .attr('dy', i ? '1.2em' : 0)
          .text(text),
      );
    });

  // ── 8. Tooltip & detail panel (Task 9.3) ──────────────────────────────────
  const tooltip = document.getElementById('ap-tooltip');

  // Node score = CVSS v3.1 Environmental severity of the device's top finding in
  // CISA SSVC order (Database/evidence_store.apply_all). Engine fallbacks have no decision.
  const DECISION_COLOR = { Act: '#ff3355', Attend: '#ff8c00', 'Track*': '#ffd700', Track: '#5a8a9f' };
  function decisionText(d) {
    if (d.ssvc_decision)
      return `<span style="color:${DECISION_COLOR[d.ssvc_decision] || 'inherit'};font-weight:bold">${escapeHtml(d.ssvc_decision.toUpperCase())}</span>`;
    return `<span style="color:var(--text-muted)" title="${escapeHtml(d.score_basis || '')}">Not CISA-assessed</span>`;
  }

  function showTooltip(event, d) {
    const attackedStr = d.is_attacked ? '⚠ YES' : 'No';
    const zoneStr = d.zone || '—';
    const critStr = d.criticality != null ? Number(d.criticality).toFixed(2) : '—';
    const riskStr =
      d.top_cve_id && d.risk_score != null ? Number(d.risk_score).toFixed(1) : 'Not assessed';
    const severityLabel = d.ssvc_decision ? 'CISA severity' : 'Score (engine fallback)';

    const cveBlock = d.top_cve_id
      ? `
            <div style="margin-top:6px;padding-top:6px;border-top:1px solid rgba(90,138,159,0.3)">
                <span style="color:var(--text-muted)">Candidate:</span>
                <span style="color:var(--accent-red);font-weight:bold">${d.top_cve_id}</span>
                <span style="color:var(--text-muted)">(CVSS ${d.top_cve_cvss != null ? Number(d.top_cve_cvss).toFixed(1) : '—'}${d.top_cve_tier ? ', ' + d.top_cve_tier : ''})</span>
            </div>`
      : `
            <div style="margin-top:6px;padding-top:6px;border-top:1px solid rgba(90,138,159,0.3);color:var(--text-muted)">
                No scored CVE evidence
            </div>`;

    tooltip.innerHTML = `
            <div style="color:var(--accent-cyan);font-weight:bold;margin-bottom:4px">
                ${pathDeviceCell(d.id)}
            </div>
            <div><span style="color:var(--text-muted)">Zone:</span>
                 <span style="color:${zoneStr === 'OT' ? '#ff8c00' : '#5a8a9f'}">${zoneStr}</span></div>
            <div><span style="color:var(--text-muted)">Criticality:</span>
                 <span>${critStr}</span></div>
            <div><span style="color:var(--text-muted)">CISA decision:</span> ${decisionText(d)}</div>
            <div><span style="color:var(--text-muted)">${severityLabel}:</span>
                 <span style="color:var(--accent-orange)">${riskStr}</span></div>
            <div><span style="color:var(--text-muted)">Attacked:</span>
                 <span style="color:${d.is_attacked ? 'var(--accent-red)' : 'var(--text-muted)'}">${attackedStr}</span></div>
            ${cveBlock}`;

    tooltip.style.display = 'block';
    moveTooltip(event);
    updateDetailPanel(d);
  }

  function moveTooltip(event) {
    const x = event.clientX + 14;
    const y = event.clientY - 10;
    tooltip.style.left = x + 'px';
    tooltip.style.top = y + 'px';
  }

  function hideTooltip() {
    tooltip.style.display = 'none';
  }

  function updateDetailPanel(d) {
    // Static fallback for touch devices (Requirement 7.4)
    const zoneStr = d.zone || '—';
    const critStr = d.criticality != null ? Number(d.criticality).toFixed(2) : '—';
    const riskStr =
      d.top_cve_id && d.risk_score != null ? Number(d.risk_score).toFixed(1) : 'Not assessed';
    const severityLabel = d.ssvc_decision ? 'CISA severity' : 'Score (engine fallback)';
    const roleStr = ENTRY_POINTS.has(d.id)
      ? 'Entry Point'
      : TARGETS.has(d.id)
        ? 'Target'
        : 'Intermediate';

    document.getElementById('detail-panel-body').innerHTML = `
            <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px 24px;
                        font-family:'Share Tech Mono',monospace;font-size:12px">
                <div>
                    <div style="color:var(--text-muted);font-size:10px;
                                text-transform:uppercase;margin-bottom:2px">Device</div>
                    <div style="color:var(--accent-cyan);font-weight:bold">
                        ${pathDeviceCell(d.id)}</div>
                </div>
                <div>
                    <div style="color:var(--text-muted);font-size:10px;
                                text-transform:uppercase;margin-bottom:2px">Role</div>
                    <div style="color:${
                      ENTRY_POINTS.has(d.id) ? '#00d4ff' : TARGETS.has(d.id) ? '#ff3355' : '#ff8c00'
                    }">${roleStr}</div>
                </div>
                <div>
                    <div style="color:var(--text-muted);font-size:10px;
                                text-transform:uppercase;margin-bottom:2px">Zone</div>
                    <div style="color:${zoneStr === 'OT' ? '#ff8c00' : '#5a8a9f'}">${zoneStr}</div>
                </div>
                <div>
                    <div style="color:var(--text-muted);font-size:10px;
                                text-transform:uppercase;margin-bottom:2px">Criticality</div>
                    <div>${critStr}</div>
                </div>
                <div>
                    <div style="color:var(--text-muted);font-size:10px;
                                text-transform:uppercase;margin-bottom:2px">${severityLabel}</div>
                    <div style="color:var(--accent-orange);font-size:16px;
                                font-family:'Orbitron',monospace">${riskStr}</div>
                </div>
                <div>
                    <div style="color:var(--text-muted);font-size:10px;
                                text-transform:uppercase;margin-bottom:2px">CISA SSVC decision</div>
                    <div>${decisionText(d)}</div>
                </div>
                <div>
                    <div style="color:var(--text-muted);font-size:10px;
                                text-transform:uppercase;margin-bottom:2px">IDS signature match</div>
                    <div style="color:${d.is_attacked ? 'var(--accent-red)' : 'var(--text-muted)'}">
                        ${d.is_attacked ? 'Rule matched — verify activity' : 'No signature flag'}</div>
                </div>
                <div>
                    <div style="color:var(--text-muted);font-size:10px;
                                text-transform:uppercase;margin-bottom:2px">Top candidate CVE</div>
                    <div style="color:${d.top_cve_id ? 'var(--accent-red)' : 'var(--text-muted)'};font-weight:${d.top_cve_id ? 'bold' : 'normal'}">
                        ${
                          d.top_cve_id
                            ? `${d.top_cve_id} (CVSS ${d.top_cve_cvss != null ? Number(d.top_cve_cvss).toFixed(1) : '—'}${d.top_cve_tier ? ', ' + d.top_cve_tier : ''})`
                            : 'No scored CVE association'
                        }</div>
                </div>
            </div>
            ${
              d.top_cve_desc
                ? `
            <div style="margin-top:12px;padding-top:12px;border-top:1px solid rgba(90,138,159,0.3);
                        font-family:'Share Tech Mono',monospace;font-size:12px">
                <div style="color:var(--text-muted);font-size:10px;
                            text-transform:uppercase;margin-bottom:4px">Candidate vulnerability description — verify applicability</div>
                <div style="color:var(--text-primary,#ccc);line-height:1.5">${escapeHtml(d.top_cve_desc)}</div>
            </div>`
                : '<div style="margin-top:12px;color:var(--text-muted);font-size:12px">' +
                  (d.top_cve_id
                    ? 'Candidate description unavailable in the current snapshot.'
                    : 'No scored CVE association; this does not establish that the asset is safe.') +
                  '</div>'
            }`;
  }

  // Bind mouse events
  node.on('mouseover', showTooltip).on('mousemove', moveTooltip).on('mouseout', hideTooltip);

  // ── 9. Simulation tick ────────────────────────────────────────────────────
  simulation.on('tick', () => {
    nodesData.forEach((d) => {
      d.x = Math.max(80, Math.min(W - 80, d.x));
      d.y = Math.max(45, Math.min(H - 80, d.y));
    });
    function endpoint(d, source) {
      const dx = d.target.x - d.source.x,
        dy = d.target.y - d.source.y,
        length = Math.hypot(dx, dy) || 1;
      const radius = nodeRadius((source ? d.source : d.target).risk_score) + 3;
      return source
        ? [d.source.x + (dx / length) * radius, d.source.y + (dy / length) * radius]
        : [d.target.x - (dx / length) * radius, d.target.y - (dy / length) * radius];
    }
    link
      .attr('x1', (d) => endpoint(d, true)[0])
      .attr('y1', (d) => endpoint(d, true)[1])
      .attr('x2', (d) => endpoint(d, false)[0])
      .attr('y2', (d) => endpoint(d, false)[1]);

    node.attr('transform', (d) => `translate(${d.x},${d.y})`);
  });

  // ── Drag helpers ──────────────────────────────────────────────────────────
  function dragStarted(event, d) {
    if (!event.active) simulation.alphaTarget(0.3).restart();
    d.fx = d.x;
    d.fy = d.y;
  }
  function dragged(event, d) {
    d.fx = event.x;
    d.fy = event.y;
  }
  function dragEnded(event, d) {
    if (!event.active) simulation.alphaTarget(0);
    d.fx = null;
    d.fy = null;
  }
}

// ── Ranked path table ─────────────────────────────────────────────────────────
function renderPathTable(paths) {
  const container = document.getElementById('path-table-container');
  const loadingEl = document.getElementById('path-table-loading');
  if (loadingEl) loadingEl.style.display = 'none';
  if (!container) return;

  if (!paths.length) {
    container.innerHTML = `
            <div class="empty-state">
                <i class="bi bi-diagram-3"></i>
                <p>No attack paths computed yet.</p>
            </div>`;
    return;
  }

  const countEl = document.getElementById('ap-table-count');
  if (countEl) countEl.textContent = `${paths.length} path${paths.length > 1 ? 's' : ''}`;

  const rows = paths
    .map((p, i) => {
      const isDanger = i === 0; // lowest cost = highest risk
      const pathStr = formatPath(p.path_json);
      const maxRisk = p.max_risk_on_path != null ? p.max_risk_on_path.toFixed(1) : '—';
      const riskCol =
        p.max_risk_on_path >= 8
          ? 'var(--accent-red)'
          : p.max_risk_on_path >= 5
            ? 'var(--accent-orange)'
            : 'var(--accent-yellow)';

      return `<tr class="${isDanger ? 'table-danger-ot' : ''}">
            <td style="font-family:'Share Tech Mono',monospace;font-size:13px;
                       color:${isDanger ? 'var(--accent-red)' : 'var(--text-muted)'}">
                ${isDanger ? '⚠ ' : ''}${i + 1}
            </td>
            <td style="font-weight:600;color:var(--accent-red)">
                ${p.entry_asset ? pathDeviceCell(p.entry_asset) : '—'}
            </td>
            <td style="font-family:'Share Tech Mono',monospace;font-size:11px;
                       color:var(--text-muted);max-width:320px;white-space:normal">
                ${pathStr}
            </td>
            <td style="font-weight:600;color:var(--accent-orange)">
                ${p.target_asset ? pathDeviceCell(p.target_asset) : '—'}
            </td>
            <td style="font-family:'Share Tech Mono',monospace;font-size:13px;text-align:center">
                ${p.hops != null ? p.hops : '—'}
            </td>
            <td>
                <span style="font-family:'Orbitron',monospace;font-size:13px;color:${riskCol}">
                    ${maxRisk}
                </span>
            </td>
        </tr>`;
    })
    .join('');

  container.innerHTML = `
        <table class="ot-table">
            <thead>
                <tr>
                    <th>Rank</th>
                    <th>Entry Point</th>
                    <th>Path</th>
                    <th>Target</th>
                    <th style="text-align:center">Hops</th>
                    <th title="Highest CISA severity (CVSS v3.1 Environmental) on the path">Max Severity</th>
                </tr>
            </thead>
            <tbody>${rows}</tbody>
        </table>`;
}

// ── Zoom controls (buttons call these; renderGraph() populates window._apGraphZoom) ──
// Applied immediately (not via .transition()) — verified more reliable than
// an animated transition, which depends on requestAnimationFrame and can be
// throttled/delayed in some browser contexts.
function graphZoomBy(factor) {
  const z = window._apGraphZoom;
  if (!z) return;
  z.zoom.scaleBy(z.svg, factor);
}

function graphZoomReset() {
  const z = window._apGraphZoom;
  if (!z) return;
  z.zoom.transform(z.svg, d3.zoomIdentity);
}

// ── Helpers ───────────────────────────────────────────────────────────────────
function formatPath(pathJson) {
  try {
    const nodes = typeof pathJson === 'string' ? JSON.parse(pathJson) : pathJson;
    if (!Array.isArray(nodes)) return String(pathJson);
    return nodes
      .map((n) => `<span style="color:var(--text-primary)">${n.replace(/_/g, ' ')}</span>`)
      .join(' <span style="color:var(--accent-cyan)">→</span> ');
  } catch (_) {
    return String(pathJson || '—');
  }
}

function setError(msg) {
  const totalEl = document.getElementById('ap-total');
  if (totalEl) totalEl.textContent = 'ERR';
  const entryEl = document.getElementById('ap-entry');
  if (entryEl) entryEl.textContent = '—';
  const targetEl = document.getElementById('ap-target');
  if (targetEl) targetEl.textContent = '—';
  const statusEl = document.getElementById('ap-graph-status');
  if (statusEl) statusEl.textContent = 'API ERROR';
  const container = document.getElementById('graph-container');
  if (container) {
    container.innerHTML = `<div style="padding:20px;color:var(--accent-red);font-family:'Share Tech Mono',monospace;font-size:12px">Error: ${msg}</div>`;
  }
  const tableLoading = document.getElementById('path-table-loading');
  if (tableLoading) tableLoading.style.display = 'none';
  const tableContainer = document.getElementById('path-table-container');
  if (tableContainer)
    tableContainer.innerHTML = `
        <div class="empty-state">
            <i class="bi bi-exclamation-triangle" style="color:var(--accent-red)"></i>
            <p style="color:var(--accent-red)">Failed to load attack paths: ${msg}</p>
        </div>`;
}
// Keep the graph as the user left it while it is zoomed or panned.
CaveOT.pauseRefreshWhile(() => {
  const z = window._apGraphZoom;
  if (!z) return false;
  const t = d3.zoomTransform(z.svg.node());
  return t.k !== 1 || t.x !== 0 || t.y !== 0;
});
CaveOT.pollWhenChanged(['/api/attack_paths', '/api/attack_path_nodes'], loadAttackPaths);
