(() => {
  const button = document.getElementById('projection-toggle');
  if (!button) return;
  const key = 'caveot-projection-mode';
  const apply = (enabled) => {
    document.body.classList.toggle('projection-mode', enabled);
    button.setAttribute('aria-pressed', String(enabled));
    button.textContent = enabled ? 'Projection mode: on' : 'Projection mode';
    if (window.Chart) {
      Chart.defaults.font.size = enabled ? 18 : 16;
      Object.values(Chart.instances).forEach((chart) => chart.update('none'));
    }
  };
  try {
    apply(localStorage.getItem(key) === 'on');
  } catch {
    apply(false);
  }
  button.addEventListener('click', () => {
    const enabled = !document.body.classList.contains('projection-mode');
    apply(enabled);
    try {
      localStorage.setItem(key, enabled ? 'on' : 'off');
    } catch {
      /* Private storage may be unavailable. */
    }
  });
})();
