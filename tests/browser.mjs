// Shared by the browser test suites: the test browser, certificates, page mocks, helpers.
// Reads the same command line: <suite>.mjs ./ezxfer [--tls]
import { spawn, execSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

export const here = path.dirname(new URL(import.meta.url).pathname);
function load(name) {
  const tries = [createRequire(path.join(here, 'package.json'))];
  try { tries.push(createRequire(path.join(execSync('npm root -g').toString().trim(), 'noop.js'))); } catch {}
  if (process.env.NODE_PATH) for (const p of process.env.NODE_PATH.split(':')) tries.push(createRequire(path.join(p, 'noop.js')));
  for (const r of tries) { try { return { mod: r(name), file: r.resolve(name) }; } catch {} }
  return null;
}
const pw = load('playwright');
// `make test` goes on without a browser; the engine tests were asked for, so there it's an error.
function noBrowser(what) {
  const wanted = path.basename(process.argv[1]) === 'engines.mjs';
  console.log(`${what} not installed - ${wanted ? 'needed for these tests' : 'skipping browser tests'}. To install it:\n` +
    '  (cd tests && npm install && npx playwright install chromium)');
  process.exit(wanted ? 1 : 0);
}
if (!pw) noBrowser('Playwright');
const { chromium } = pw.mod;
export const { devices } = pw.mod;
export const jsqr = load('jsqr');

export const BIN = path.resolve(process.argv[2] || './ezxfer');
export const TLS = process.argv.includes('--tls');
export const SCHEME = TLS ? 'https' : 'http';
export const OUT = process.env.E2E_OUT || fs.mkdtempSync(path.join(os.tmpdir(), 'ezxfer-e2e-'));
export const certArgs = [];
let spki = '';
if (TLS) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ezxfer-e2e-cert-'));
  execSync(`openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=ezxfer-e2e ` +
    `-keyout ${dir}/key.pem -out ${dir}/cert.pem`, { stdio: 'ignore' });
  certArgs.push('--cert', `${dir}/cert.pem`, '--key', `${dir}/key.pem`);
  // Make the browser trust this certificate, as a real setup would (e.g. mkcert):
  // Chrome only allows service workers on sites with a trusted certificate.
  spki = execSync(`openssl x509 -in ${dir}/cert.pem -pubkey -noout | openssl pkey -pubin -outform der | ` +
    'openssl dgst -sha256 -binary | openssl base64').toString().trim();
}
console.log(`mode: ${TLS ? 'HTTPS/WSS (self-signed certificate, trusted by the test browser)' : 'plain HTTP/WS'}`);
export const sha = (b) => createHash('sha256').update(b).digest('hex');
export let passed = 0;
export function ok(name, extra = '') { passed++; console.log(`  ok  ${name}${extra ? '  ' + extra : ''}`); }
// A valid key that differs from `k`.
export const E2E_wrongKey = (k) => (k[0] === 'A' ? 'B' : 'A') + k.slice(1);
export function assert(c, msg) { if (!c) throw new Error('assertion failed: ' + msg); }

// What the page calls this computer (deviceName() in index.html).
export const THIS_COMPUTER = { darwin: 'Mac', win32: 'Windows PC' }[process.platform] || 'Linux computer';

export const freePort = () => new Promise((res) => { const s = net.createServer().listen(0, () => { const p = s.address().port; s.close(() => res(p)); }); });

// Talk to the server directly even if an HTTP(S)_PROXY is configured.
const browserEnv = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/_proxy$/i.test(k)));
if (!fs.existsSync(chromium.executablePath())) noBrowser('Chromium for Playwright');
export const browser = await chromium.launch({
  args: ['--no-proxy-server', ...(spki ? [`--ignore-certificate-errors-spki-list=${spki}`] : [])], env: browserEnv });
export const errors = [];
export function watch(page, label) {
  page.on('pageerror', (e) => errors.push(`${label}: ${e.message}`));
  page.on('console', (m) => { if (m.type() === 'error') errors.push(`${label} console: ${m.text()}`); });
}

// Simulates the File System Access API save dialog, collecting written bytes.
export const mockSavePicker = () => {
  window.__saved = {};
  window.showSaveFilePicker = async ({ suggestedName }) => {
    if (window.__pickerDelay) await new Promise((r) => setTimeout(r, window.__pickerDelay));  // user choosing a place
    let saved = null;
    return {
    getFile: async () => { if (!saved) throw new DOMException('not found', 'NotFoundError'); return saved; },
    createWritable: async () => {
      const parts = [];
      return {
        write: async (d) => {
          if (window.__writeRate) await new Promise((r) => setTimeout(r, d.byteLength / window.__writeRate * 1000));
          const bytes = new Uint8Array(d.buffer ? d.buffer.slice(d.byteOffset, d.byteOffset + d.byteLength) : d);
          if (window.__corruptNextWrite && bytes.length) { window.__corruptNextWrite = false; bytes[0] ^= 1; }  // a faulty disk or browser
          parts.push(bytes); },
        close: async () => {
          const blob = new Blob(parts);
          saved = new File(parts, suggestedName);
          const digest = await crypto.subtle.digest('SHA-256', await blob.arrayBuffer());
          window.__saved[suggestedName] = { size: blob.size, sha: [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('') };
        },
        abort: async () => { window.__saved[suggestedName] = 'aborted'; },
      };
    },
  }; };
};

// Records Screen Wake Lock requests/releases.
export const mockWakeLock = () => {
  window.__wake = { log: [], held: false };
  Object.defineProperty(Navigator.prototype, 'wakeLock', { configurable: true, value: {
    request: async (type) => {
      const listeners = [];
      window.__wake.log.push('request:' + type); window.__wake.held = true;
      return {
        addEventListener: (ev, fn) => listeners.push(fn),
        release: async () => { window.__wake.log.push('release'); window.__wake.held = false; listeners.forEach((f) => f()); },
      };
    },
  } });
};

// Records every WebSocket frame the page sends and receives, as the network sees it.
export const recordFrames = () => {
  window.__frames = { out: [], in: [] };
  const send = WebSocket.prototype.send;
  WebSocket.prototype.send = function (d) {
    window.__frames.out.push(d instanceof Blob ? d.arrayBuffer().then((b) => new Uint8Array(b)) : d);
    return send.call(this, d);
  };
  window.WebSocket = class extends window.WebSocket {
    constructor(...a) { super(...a); window.__sock = this; this.addEventListener('message', (e) => window.__frames.in.push(e.data)); }
  };
  // Which of `needles` (strings) appear in any recorded frame, in either direction.
  window.__leaks = async (needles) => {
    const frames = await Promise.all([...window.__frames.out, ...window.__frames.in]);
    const bytes = frames.map((f) => (typeof f === 'string' ? new TextEncoder().encode(f) : new Uint8Array(f)));
    const has = (hay, n) => { outer: for (let i = 0; i + n.length <= hay.length; i++) { for (let j = 0; j < n.length; j++) if (hay[i + j] !== n[j]) continue outer; return true; } return false; };
    return needles.filter((s) => bytes.some((b) => has(b, new TextEncoder().encode(s))));
  };
  // What the page put on the wire (after the receiver's slot): text frame types, and binary frame sizes.
  window.__sent = async () => (await Promise.all(window.__frames.out)).map((f) => (typeof f === 'string' ? JSON.parse(f.replace(/^\d/, '')).type : f.byteLength));
};

// Decodes the page's QR code image, as a phone camera would.
export async function scanQR(page) {
  await page.addScriptTag({ path: jsqr.file });
  return page.evaluate(() => {
    const c = document.createElement('canvas'); c.width = c.height = 400;
    const g = c.getContext('2d'); g.fillStyle = '#fff'; g.fillRect(0, 0, 400, 400); g.drawImage(document.getElementById('qr'), 0, 0, 400, 400);
    const r = window.jsQR(g.getImageData(0, 0, 400, 400).data, 400, 400);
    return r && r.data;
  });
}

export const row = (page, list, name) => page.locator(`#${list} .item`, { has: page.locator('.name', { hasText: name }) });
