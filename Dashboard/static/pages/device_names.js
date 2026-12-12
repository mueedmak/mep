// Device naming shared by every dashboard page (loaded before base.js).
// Kept in its own file, free of DOM/Chart side effects, so UI tests can load it.
// Uses escapeHtml() from base.js at call time.

// ── Device naming: one format on every page ──────────────────────────────
// Bold line = plant role (e.g. "SCADA Server"); second line = configured
// vendor and model (e.g. "Dell iDRAC 8"), so a device is recognisable on any page.

/** Plant role of a device, e.g. "SCADA_Server" -> "SCADA Server". */
function deviceName(asset) {
  const role = String(asset?.device_type || asset?.device_name || '').replace(/_/g, ' ').trim();
  return role || deviceModel(asset) || 'Unknown device';
}

/** Configured vendor and model, e.g. "Dell iDRAC 8". */
function deviceModel(asset) {
  return `${asset?.vendor || ''} ${asset?.product || ''}`.trim();
}

/** One-line text label, e.g. "SCADA Server (Dell iDRAC 8)", for titles and dropdowns. */
function deviceLabel(asset) {
  const name = deviceName(asset);
  const model = deviceModel(asset);
  return model && model !== name ? `${name} (${model})` : name;
}

/** Two-line HTML cell: bold role, then model plus optional extra (e.g. "ip:port"). */
function deviceCell(asset, extra = '') {
  const model = deviceModel(asset);
  const detail = [model !== deviceName(asset) ? model : '', extra].filter(Boolean).join(' · ');
  return (
    `<div style="font-weight:600">${escapeHtml(deviceName(asset))}</div>` +
    (detail ? `<div style="font-size:11px;color:var(--text-muted)">${escapeHtml(detail)}</div>` : '')
  );
}
