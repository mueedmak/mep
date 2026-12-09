// Isolated headless Edge review. Credentials stay in memory and never in output.
const fs = require('fs'),
  path = require('path'),
  crypto = require('crypto');
const root = path.resolve(__dirname, '..');
const debugPort = Number(process.env.CAVE_OT_UI_DEBUG_PORT || 9333);
const report =
  process.argv[2] ||
  path.join(
    root,
    'Testing',
    'reports',
    'browser-review-' + new Date().toLocaleDateString('en-CA') + '.json',
  );
let browserSocket;
const watchdog = setTimeout(() => {
  console.error('Browser review exceeded two minutes');
  process.exit(1);
}, 120000);
watchdog.unref();
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const output = path.join(root, '.local', 'ui-review');
fs.mkdirSync(output, { recursive: true });
function code(secret) {
  let bits = 0,
    value = 0,
    bytes = [];
  for (const c of secret.replace(/=/g, '')) {
    value = (value << 5) | 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >> bits) & 255);
    }
  }
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const hash = crypto.createHmac('sha1', Buffer.from(bytes)).update(counter).digest();
  return String((hash.readUInt32BE(hash[19] & 15) & 0x7fffffff) % 1000000).padStart(6, '0');
}
(async () => {
  let targets;
  for (let attempt = 0; attempt < 40; attempt++) {
    try {
      targets = await fetch('http://127.0.0.1:' + debugPort + '/json/list').then((r) => r.json());
      break;
    } catch {
      await sleep(250);
    }
  }
  if (!targets) throw Error('Isolated browser did not start');
  const target = targets.find((t) => t.type === 'page' && !/^(edge|chrome):/.test(t.url));
  if (!target) throw Error('No isolated application browser page');
  const socket = (browserSocket = new WebSocket(target.webSocketDebuggerUrl));
  await new Promise((r, j) => {
    socket.onopen = r;
    socket.onerror = () => j(Error('Browser connection failed'));
  });
  let next = 0;
  const pending = new Map(),
    errors = [];
  socket.onmessage = (event) => {
    const d = JSON.parse(event.data);
    if (d.id) {
      const p = pending.get(d.id);
      pending.delete(d.id);
      if (d.error) p.reject(Error(d.error.message));
      else p.resolve(d.result);
    } else if (d.method === 'Runtime.exceptionThrown') errors.push(d.params.exceptionDetails.text);
  };
  const send = (method, params = {}) =>
    new Promise((resolve, reject) => {
      const id = ++next;
      pending.set(id, { resolve, reject });
      socket.send(JSON.stringify({ id, method, params }));
    });
  const evaluate = async (expression) => {
    const r = await send('Runtime.evaluate', {
      expression,
      returnByValue: true,
      awaitPromise: true,
    });
    if (r.exceptionDetails) throw Error('Browser evaluation failed');
    return r.result.value;
  };
  const wait = async (expression) => {
    const until = Date.now() + 20000;
    while (Date.now() < until) {
      try {
        if (await evaluate(expression)) return;
      } catch {}
      await sleep(200);
    }
    throw Error('Browser page did not become ready');
  };
  await send('Page.enable');
  await send('Runtime.enable');
  await send('Emulation.setDeviceMetricsOverride', {
    width: 1440,
    height: 1100,
    deviceScaleFactor: 1,
    mobile: false,
  });
  await send('Page.navigate', { url: 'http://127.0.0.1:5000/login' });
  await wait("document.querySelector('#username') && document.querySelector('#password')");
  const settings = Object.fromEntries(
    fs
      .readFileSync(path.join(root, '.local', 'admin-bootstrap.txt'), 'utf8')
      .split(/\r?\n/)
      .filter((s) => s.includes(': '))
      .map((s) => {
        const i = s.indexOf(': ');
        return [s.slice(0, i), s.slice(i + 2)];
      }),
  );
  await evaluate(
    `(()=>{document.querySelector('#username').value=${JSON.stringify(settings.Username)};document.querySelector('#password').value=${JSON.stringify(settings.Password)};document.querySelector('#otp').value=${JSON.stringify(code(settings['TOTP secret']))};document.querySelector('form').requestSubmit();return true;})()`,
  );
  await wait("location.pathname==='/' && document.querySelector('.nav-link')");
  const reviewed = [];
  for (const name of ['evidence', 'remediation', 'attack_paths']) {
    await send('Page.navigate', { url: 'http://127.0.0.1:5000/' + name });
    const condition =
      name === 'evidence'
        ? "document.querySelector('#evidence-asset')?.options.length>0 && document.querySelector('#evidence-identity')?.textContent.length>0"
        : name === 'remediation'
          ? "document.querySelector('#rm-rec-wrap')?.style.display==='block'"
          : "document.readyState==='complete'";
    await wait(condition);
    await sleep(800);
    const shot = await send('Page.captureScreenshot', {
      format: 'png',
      captureBeyondViewport: false,
    });
    fs.writeFileSync(path.join(output, name + '.png'), Buffer.from(shot.data, 'base64'));
    reviewed.push({
      page: name,
      title: await evaluate('document.title'),
      body_has_content: await evaluate('document.body.innerText.length>200'),
    });
  }
  await send('Page.navigate', { url: 'http://127.0.0.1:5000/assets' });
  await wait("typeof allAssets!=='undefined' && allAssets.length>0");
  const escaped = await evaluate(
    `(()=>{window.__xss=0;const sample={...allAssets[0],vendor:'bad" onmouseover="window.__xss=1" data-x="',product:"x');window.__xss=1;//"};renderAssets([sample]);const card=document.querySelector('[data-search]');return card.getAttribute('onmouseover')===null && document.querySelector('#assets-grid .panel').getAttribute('onclick')==='openAsset('+sample.id+')' && window.__xss===0;})()`,
  );
  if (!escaped) throw Error('Asset text escaped its display context');
  const result = {
    reviewed,
    asset_text_injection_check: escaped,
    uncaught_browser_exceptions: errors,
  };
  fs.mkdirSync(path.dirname(path.resolve(report)), { recursive: true });
  fs.writeFileSync(report, JSON.stringify(result, null, 2));
  console.log(JSON.stringify(result, null, 2));
  socket.close();
})().catch((e) => {
  console.error(e.message);
  browserSocket?.close();
  process.exitCode = 1;
});
