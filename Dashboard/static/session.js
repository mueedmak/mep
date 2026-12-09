// All same-origin write requests use the signed session's CSRF token.
(() => {
  const original = window.fetch.bind(window);
  window.fetch = async (input, options = {}) => {
    const target = new URL(input instanceof Request ? input.url : input, location.href);
    const method = options.method || (input instanceof Request ? input.method : 'GET');
    if (
      target.origin === location.origin &&
      !['GET', 'HEAD', 'OPTIONS'].includes(method.toUpperCase())
    ) {
      const headers = new Headers(
        options.headers || (input instanceof Request ? input.headers : {}),
      );
      headers.set('X-CSRF-Token', document.querySelector('meta[name="csrf-token"]')?.content || '');
      options = { ...options, headers };
    }
    const result = await original(input, options);
    if (target.origin === location.origin && result.status === 401) location.assign('/login');
    return result;
  };
})();
