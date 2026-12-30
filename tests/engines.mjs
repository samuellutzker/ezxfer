// The page in other browser engines, paired with Chromium as the other device:
//   node tests/engines.mjs ./ezxfer firefox|webkit|safari [--tls]
// Playwright's own Firefox and WebKit are patched builds that need a download, so this
// drives installed browsers through WebDriver:
//   firefox  needs firefox and geckodriver (macOS: brew install geckodriver)
//   webkit   Linux only: needs WebKitGTK's WebKitWebDriver and MiniBrowser (Debian: webkit2gtk-driver)
//   safari   macOS, after `safaridriver --enable`; downloads aren't checked on disk
// Paths can be given with FIREFOX, GECKODRIVER, WEBKITDRIVER, MINIBROWSER. Linux needs a
// display, e.g. xvfb-run.
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { BIN, SCHEME, TLS, assert, browser, certArgs, errors, freePort, mockSavePicker, ok, passed, row, sha, watch } from './browser.mjs';

const ENGINE = process.argv[3];
const home = fs.mkdtempSync(path.join(os.tmpdir(), 'ezxfer-engine-'));
const downloads = path.join(home, 'home');  // MiniBrowser saves to the home directory
fs.mkdirSync(downloads);
const IPHONE = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1';
const DRIVERS = {
  firefox: {
    cmd: process.env.GECKODRIVER || 'geckodriver', args: (port) => ['--port', port, '--websocket-port', '0'],
    caps: (ua) => ({ 'moz:firefoxOptions': {
      ...(process.env.FIREFOX ? { binary: process.env.FIREFOX } : {}), args: ['-headless'],
      prefs: { 'browser.download.folderList': 2, 'browser.download.dir': downloads, 'browser.download.useDownloadDir': true,
               'browser.download.always_ask_before_handling_new_types': false, 'network.proxy.type': 0,
               ...(ua ? { 'general.useragent.override': ua } : {}) } } }),
  },
  webkit: {
    cmd: process.env.WEBKITDRIVER || 'WebKitWebDriver', args: (port) => ['-p', port],
    caps: (ua) => ({ 'webkitgtk:browserOptions': {
      binary: process.env.MINIBROWSER || ['x86_64', 'aarch64'].map((a) => `/usr/lib/${a}-linux-gnu/webkit2gtk-4.1/MiniBrowser`).find(fs.existsSync),
      args: ['--automation', ...(ua ? ['--user-agent=' + ua] : [])] } }),
  },
  safari: { cmd: 'safaridriver', args: (port) => ['-p', port], caps: () => ({ browserName: 'safari' }), noDisk: true },
};
const driver = DRIVERS[ENGINE];
if (!driver) { console.log('usage: engines.mjs ./ezxfer firefox|webkit|safari [--tls]'); process.exit(2); }
if (ENGINE === 'safari' && TLS) { console.log('Safari does not accept self-signed certificates in tests - skipping --tls'); await browser.close(); process.exit(0); }

const SAVED = driver.noDisk ? 'verified by the page' : 'identical on disk';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(what, fn, ms = 20000) {
  for (const end = Date.now() + ms; ; await sleep(100)) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) throw new Error('timed out: ' + what);
  }
}

// ---------- a minimal WebDriver client: one browser per page ----------
const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/_proxy$/i.test(k)));
if (ENGINE !== 'safari') Object.assign(env, { HOME: downloads, WEBKIT_DISABLE_COMPOSITING_MODE: '1' });
const running = new Set();
async function open(url, ua) {
  const port = await freePort();
  const proc = spawn(driver.cmd, driver.args(String(port)), { env, stdio: 'ignore' });
  let failed = null;
  proc.on('error', (e) => { failed = new Error(`cannot run ${driver.cmd} (${e.code}); see the top of tests/engines.mjs for what is needed`); });
  running.add(proc);
  const call = async (method, p, body) => {
    const r = await fetch(`http://127.0.0.1:${port}${p}`, { method, headers: { 'Content-Type': 'application/json' }, body: body && JSON.stringify(body), signal: AbortSignal.timeout(60000) });
    const { value } = await r.json();
    if (!r.ok) throw new Error(`${method} ${p}: ${value.error}: ${value.message}`);
    return value;
  };
  await until(driver.cmd + ' is up', () => { if (failed) throw failed; return call('GET', '/status').then(() => true, () => false); });
  const s = '/session/' + (await call('POST', '/session', { capabilities: { alwaysMatch: { ...(ENGINE !== 'safari' && { acceptInsecureCerts: true }), ...driver.caps(ua) } } })).sessionId;
  const find = async (css) => Object.values(await call('POST', s + '/element', { using: 'css selector', value: css }))[0];
  const page = {
    goto: (u) => call('POST', s + '/url', { url: u }),
    run: (script, ...args) => call('POST', s + '/execute/sync', { script, args }),
    click: async (css) => call('POST', `${s}/element/${await find(css)}/click`, {}),
    type: async (css, text) => call('POST', `${s}/element/${await find(css)}/value`, { text }),
    closeTab: () => call('DELETE', s + '/window'),
    quit: async () => { await call('DELETE', s).catch(() => {}); proc.kill(); running.delete(proc); },
    wait: (js, ms) => until(js, () => page.run('return ' + js), ms),
  };
  await page.goto(url);
  await page.wait('!!(window.ezxfer && window.ezxfer.session)');
  return page;
}

// ---------- helpers ----------
const port = await freePort();
const server = spawn(BIN, ['-p', String(port), '--quiet', ...certArgs], { stdio: 'inherit' });
await sleep(300);
const BASE = `${SCHEME}://127.0.0.1:${port}/`;  // a secure context, also without TLS
const lan = Object.values(os.networkInterfaces()).flat().find((i) => i.family === 'IPv4' && !i.internal);

async function chromium(url = BASE) {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
  await ctx.addInitScript(mockSavePicker);
  const page = await ctx.newPage();
  watch(page, 'chromium');
  await page.goto(url);
  await page.waitForFunction(() => window.ezxfer && window.ezxfer.session);
  return page;
}
const peers = (page, n) => page.waitForFunction((k) => window.ezxfer.peers().filter((p) => p.ready).length === k, n);
const enginePeers = (page, n) => page.wait(`window.ezxfer.peers().filter((p) => p.ready).length === ${n}`);
const linkTo = (page, base = BASE) => page.evaluate(() => window.ezxfer.joinLink).then((l) => l.replace(/^https?:\/\/[^/]+\//, base));
const transfer = (name) => `(window.ezxfer.transfers().find((t) => t.name === '${name}') || {})`;

// Chromium sends, the engine receives. The file must be on disk, byte for byte.
async function receive(from, page, name, data, { drop, via }) {
  await from.setInputFiles('#fileInput', { name, mimeType: 'application/octet-stream', buffer: data });
  await page.wait("!!document.querySelector('#inList .item button.primary')");
  await page.click('#inList .item button.primary');
  if (drop) {
    await page.wait(`${transfer(name)}.bytes > 1e6`);
    await page.run('window.ezxfer.dropConnection(true)');
  }
  await page.wait(`${transfer(name)}.state === 'done'`, 60000);
  const used = await page.run(`return ${transfer(name)}.via`);
  assert(via.includes(used), `${name}: saved via ${used}, expected ${via}`);
  if (!driver.noDisk) {
    const file = path.join(downloads, name);
    await until(name + ' on disk', () => fs.existsSync(file) && fs.statSync(file).size === data.length).catch((e) => {
      throw new Error(`${e.message}; there: ${fs.readdirSync(downloads).map((f) => f + ' ' + fs.statSync(path.join(downloads, f)).size)}`);
    });
    assert(sha(fs.readFileSync(file)) === sha(data), `${name} on disk is identical`);
  }
  return used;
}
// Can the page read a file chosen through the driver? Asked with a file input of our own,
// so that a sandboxed browser that can't isn't mistaken for a fault of the page.
let readable = null;
async function canReadFiles(page, file) {
  if (readable !== null || !fs.statSync(file).size) return readable !== false;
  await page.run("const i = document.createElement('input'); i.type = 'file'; i.id = 'probe'; document.body.prepend(i);");
  await page.type('#probe', file);
  // again after clearing the input, as the page does
  await page.run(`const i = document.getElementById('probe'), f = i.files[0];
    const read = () => f.slice(0, 1000).arrayBuffer().then((b) => 'read ' + b.byteLength, (e) => e.name + ': ' + e.message);
    read().then((first) => { i.value = ''; return read().then((then) => { window.__probe = first + ', then ' + then; }); });`);
  const result = await page.wait('window.__probe');
  await page.run("document.getElementById('probe').remove();");
  readable = result.startsWith('read 1000');
  console.log(`  --  a file chosen through the driver: ${result}${readable ? '' : '; sending files made in the page instead'}`);
  return readable;
}
// Chooses a file whose content is handed to the page by script.
async function chooseMade(page, name, data) {
  await page.run('window.__parts = [];');
  for (let i = 0; i < data.length; i += 3 << 20) {
    await page.run('window.__parts.push(Uint8Array.from(atob(arguments[0]), (c) => c.charCodeAt(0)));', data.subarray(i, i + (3 << 20)).toString('base64'));
  }
  await page.run(`const d = new DataTransfer(), i = document.getElementById('fileInput');
    d.items.add(new File(window.__parts, arguments[0])); i.files = d.files;
    i.dispatchEvent(new Event('change', { bubbles: true }));`, name);
}
// What both pages show, for failures that can't be watched.
const SHOWN = `return JSON.stringify({ transfers: window.ezxfer.transfers(), connections: window.ezxfer.connections,
  pill: document.getElementById('pillText').textContent, hidden: document.hidden,
  rows: [...document.querySelectorAll('.item')].map((r) => r.textContent.replace(/\\s+/g, ' ').trim()),
  toasts: [...document.querySelectorAll('.toast')].map((t) => t.textContent) }, null, 1)`;

// The engine sends, Chromium receives.
async function send(page, to, name, data, drop) {
  const file = path.join(home, name);
  fs.writeFileSync(file, data);
  if (await canReadFiles(page, file)) await page.type('#fileInput', file);
  else await chooseMade(page, name, data);
  await row(to, 'inList', name).getByRole('button', { name: 'Accept' }).click();
  if (drop) {
    await to.waitForFunction((n) => window.ezxfer.transfers().find((t) => t.name === n).bytes > 1e6, name);
    await page.run('window.ezxfer.dropConnection(true)');
  }
  await to.waitForFunction((n) => window.__saved[n], name, { timeout: 60000 });
  assert((await to.evaluate((n) => window.__saved[n].sha, name)) === sha(data), `${name} arrived intact`);
}

// ---------- tests ----------
let code = 0, A, X;
try {
  const big = randomBytes(40 * 1024 * 1024 + 3), small = randomBytes(300001);
  // with a self-signed certificate browsers may refuse the service worker that streaming needs
  const STREAM = TLS || ENGINE === 'safari' ? ['stream', 'storage', 'memory'] : ['stream'];

  A = await chromium(); X = await open(await linkTo(A));
  await peers(A, 1); await enginePeers(X, 1);
  ok('joins by link', await X.run('return navigator.userAgent'));
  let via = await receive(A, X, 'to-engine.bin', big, { drop: true, via: STREAM });
  ok('receives a file, with a dropped connection; ' + SAVED, `(${via})`);
  await send(X, A, 'from-engine.bin', big, true);
  ok('sends a file, with a dropped connection; copy identical');
  await receive(A, X, 'empty.bin', Buffer.alloc(0), { via: STREAM });
  await send(X, A, 'empty2.bin', Buffer.alloc(0));
  ok('empty files');

  // reload: the same device again
  const before = await X.run('return window.ezxfer.session');
  await X.run('location.reload()');
  await sleep(500);
  await X.wait('!!(window.ezxfer && window.ezxfer.session)');
  await peers(A, 1); await enginePeers(X, 1);
  assert((await X.run('return window.ezxfer.session')) === before, 'same session');
  await send(X, A, 'after-reload.bin', small);
  ok('a reload returns to the session');

  // ---------- group; a closed tab is told apart from a lost connection ----------
  await A.check('#groupToggle');
  await X.wait("window.ezxfer.group === 'open'");
  await X.run("const n = document.getElementById('myName'); n.value = 'Xavier'; n.dispatchEvent(new Event('change', { bubbles: true }));");
  await A.waitForFunction(() => window.ezxfer.peers()[0].name === 'Xavier');
  const B = await chromium(await linkTo(A));
  await peers(A, 2); await enginePeers(X, 2);
  await send(X, B, 'to-all.bin', small);
  await A.uncheck('#groupToggle');
  await X.wait("window.ezxfer.group === 'closed'");
  await X.closeTab();
  const t0 = Date.now();
  await A.waitForFunction(() => window.ezxfer.group === 'pair', null, { timeout: 30000 });
  ok('group: name, sending to several; closing the tab counts as leaving', `(after ${Math.round((Date.now() - t0) / 1000)} s)`);
  await X.quit();
  await A.context().close(); await B.context().close();

  // ---------- encrypted ----------
  if (TLS) {
    A = await chromium();
    await A.check('#e2eToggle');
    await A.waitForFunction(() => /#k=/.test(window.ezxfer.joinLink));
    X = await open(await linkTo(A));
    await X.wait('window.ezxfer.encrypted');
    await receive(A, X, 'secret-in.bin', big, { drop: true, via: STREAM });
    await send(X, A, 'secret-out.bin', big, true);
    ok('end-to-end encrypted, both ways, with dropped connections');
    await X.quit(); await A.context().close();
  }

  // ---------- the ways to save used on iPhones and iPads, and over plain HTTP ----------
  if (ENGINE !== 'safari') {
    A = await chromium();
    X = await open(await linkTo(A), IPHONE);
    await enginePeers(X, 1);
    via = await receive(A, X, 'as-iphone.bin', big, { drop: true, via: ['storage', 'memory'] });
    ok('receives like an iPhone; ' + SAVED, `(${via})`);
    await X.quit(); await A.context().close();
  }
  if (lan && !TLS) {
    A = await chromium();
    X = await open(await linkTo(A, `http://${lan.address}:${port}/`));
    await enginePeers(X, 1);
    assert(!(await X.run('return isSecureContext')), 'plain HTTP');
    via = await receive(A, X, 'plain-http.bin', big, { drop: true, via: ['memory'] });
    await send(X, A, 'plain-http2.bin', small);
    ok('over plain HTTP from another address; ' + SAVED, `(${via})`);
    await X.quit(); await A.context().close();
  }
  assert(errors.length === 0, 'no errors in the Chromium pages: ' + errors.join('; '));
} catch (e) {
  console.error(e);
  if (X) console.log(`${ENGINE} page:`, await X.run(SHOWN).catch((x) => x.message));
  if (A) console.log('Chromium page:', await A.evaluate(`(() => { ${SHOWN} })()`).catch((x) => x.message));
  code = 1;
}
console.log(`${ENGINE} tests: ${passed} passed${code ? ', FAILED' : ''}`);
for (const p of running) p.kill();
server.kill();
await browser.close();
fs.rmSync(home, { recursive: true, force: true });
process.exit(code);
