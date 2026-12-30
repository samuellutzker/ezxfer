// Browser tests of group sessions: several devices, each sending to any other.
// Usage: node tests/e2e_group.mjs ./ezxfer [--tls]   (see browser.mjs)
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { THIS_COMPUTER, BIN, OUT, SCHEME, TLS, assert, browser, certArgs, devices, errors, freePort,
  mockSavePicker, ok, passed, recordFrames, row, sha, watch } from './browser.mjs';

const port = await freePort();
const server = spawn(BIN, ['-p', String(port), '--quiet', ...certArgs], { stdio: 'inherit' });
await new Promise((r) => setTimeout(r, 300));
const home = `${SCHEME}://127.0.0.1:${port}/`;

// (not the link's LAN address: over plain HTTP the save mock needs a secure context)
const joinAddress = async (page) => `${home}?s=${await page.evaluate(() => window.ezxfer.session)}`;

async function device(label, url, options = {}) {
  const c = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 }, ...options });
  await c.addInitScript(recordFrames);
  await c.addInitScript(mockSavePicker);
  const p = await c.newPage(); watch(p, label);
  await p.goto(url);
  await p.waitForFunction(() => window.ezxfer && window.ezxfer.session);
  return p;
}
const file = (name, buffer) => ({ name, mimeType: 'application/octet-stream', buffer });
const connectedTo = (page, n) => page.waitForFunction((k) => window.ezxfer.peers().filter((p) => p.ready).length === k, n);
const accept = (page, name) => row(page, 'inList', name).getByRole('button', { name: 'Accept' }).click();
const saved = async (page, name, buf) => {
  await page.waitForFunction((n) => window.__saved[n], name, { timeout: 60000 });
  assert((await page.evaluate((n) => window.__saved[n].sha, name)) === sha(buf), `${name} arrived intact`);
};
const state = (page, name) => page.evaluate((n) => window.ezxfer.transfers().filter((t) => t.name === n).map((t) => t.state).join(), name);
const offered = async (page, name) => (await page.evaluate((n) => window.ezxfer.transfers().some((t) => t.dir === 'in' && t.name === n), name));
const rename = async (page, name) => { await page.fill('#myName', name); await page.locator('#myName').press('Enter'); };
const chip = (page, name) => page.locator('#targets .chip', { hasText: name });

try {
  // ---------- opening a group; files can be laid out before anyone is there ----------
  const A = await device('A', home);
  assert((await A.evaluate(() => window.ezxfer.group)) === 'pair' && !(await A.isChecked('#groupToggle')), 'off by default');
  assert(await A.isHidden('#devices'), 'nothing about groups in an ordinary session');
  await A.check('#groupToggle');
  await A.waitForFunction(() => window.ezxfer.group === 'open');
  await rename(A, 'Anna');
  const photos = randomBytes(3 * 1024 * 1024 + 5);
  await A.setInputFiles('#fileInput', file('photos.zip', photos));
  await row(A, 'outList', 'photos.zip').locator('.status', { hasText: 'Offered to everyone who joins' }).waitFor();
  ok('a session becomes a group; files can be offered before anyone has joined');

  // ---------- two devices with the same name join and both get the file ----------
  const link = await joinAddress(A);
  const B = await device('B', link), C = await device('C', link);
  for (const p of [A, B, C]) await connectedTo(p, 2);
  assert(await B.isHidden('#groupBox') && await A.isVisible('#groupBox'), 'only the device that opened the session sees the switch');
  assert(await A.isVisible('#qr') && await B.isHidden('#qr'), 'the code for more to join stays on the opening device');
  await B.click('#inviteBtn');
  assert(await B.isVisible('#qr') && await B.isHidden('#joinForm'), 'others can show it');
  await B.click('#inviteBtn');
  const names = await A.evaluate(() => window.ezxfer.peers().map((p) => p.name));
  assert(new Set(names).size === 2 && names.every((n) => /\(\d+\)$/.test(n)), 'same names are told apart: ' + names);
  await rename(B, 'Ben'); await rename(C, 'Carla');
  await A.waitForFunction(() => window.ezxfer.peers().map((p) => p.name).sort().join() === 'Ben,Carla');
  await row(B, 'inList', 'photos.zip').locator('.status', { hasText: 'Anna wants to send you' }).waitFor();
  await Promise.all([accept(B, 'photos.zip'), accept(C, 'photos.zip')]);
  await saved(B, 'photos.zip', photos); await saved(C, 'photos.zip', photos);
  await row(A, 'outList', 'photos.zip').locator('.status', { hasText: 'Sent to 2 of 2' }).waitFor();
  ok('two devices join and receive the same file at once; both copies identical');

  // ---------- anyone can send: to everyone, or to some ----------
  const all = randomBytes(2 * 1024 * 1024), secret = randomBytes(300000);
  await C.setInputFiles('#fileInput', file('from-carla.bin', all));
  await Promise.all([accept(A, 'from-carla.bin'), accept(B, 'from-carla.bin')]);
  await saved(A, 'from-carla.bin', all); await saved(B, 'from-carla.bin', all);
  await chip(B, 'Carla').click();
  await B.setInputFiles('#fileInput', file('only-for-carla.bin', secret));
  await accept(C, 'only-for-carla.bin');
  await saved(C, 'only-for-carla.bin', secret);
  assert(!(await offered(A, 'only-for-carla.bin')), 'Anna is not offered it');
  if (!TLS) assert((await A.evaluate(() => window.__leaks(['only-for-carla']))).length === 0, 'and nothing about it reaches Anna');
  ok('every device can send, to everyone or only to chosen devices');

  // ---------- same transfer id from two senders ----------
  await C.evaluate(() => { for (const p of window.ezxfer.peers()) window.__sock.onmessage({ data: p.slot + JSON.stringify({ type: 'offer', id: 77, name: 'id77-' + p.name, size: 10 }) }); });
  await row(C, 'inList', 'id77-Anna').waitFor(); await row(C, 'inList', 'id77-Ben').waitFor();
  // a device can't touch transfers between others: Ben cancels Anna's
  await C.evaluate(() => { const ben = window.ezxfer.peers().find((p) => p.name === 'Ben'); window.__sock.onmessage({ data: ben.slot + JSON.stringify({ type: 'cancel', id: 77, from: 'sender' }) }); });
  await C.waitForFunction(() => window.ezxfer.transfers().find((t) => t.name === 'id77-Ben').state === 'cancelled');
  assert((await state(C, 'id77-Anna')) === 'offered', 'Anna’s is untouched');
  ok('transfers of different devices are kept apart even with equal ids');

  // ---------- latecomer; slow and dropping devices don't hold up the others ----------
  const D = await device('D', link, { ...devices['Pixel 7'] });
  for (const p of [A, B, C, D]) await connectedTo(p, 3);
  await rename(D, 'Dora');
  await row(D, 'inList', 'photos.zip').waitFor(); await row(D, 'inList', 'from-carla.bin').waitFor();
  assert(!(await offered(D, 'only-for-carla.bin')), 'not what was meant for one device');
  await accept(D, 'photos.zip'); await saved(D, 'photos.zip', photos);
  const film = randomBytes(40 * 1024 * 1024);
  await D.evaluate(() => { window.__writeRate = 1.5e6; });
  await A.setInputFiles('#fileInput', file('film.mp4', film));
  await Promise.all([B, C, D].map((p) => accept(p, 'film.mp4')));
  await C.waitForFunction(() => (window.ezxfer.transfers().find((t) => t.name === 'film.mp4') || {}).bytes > 0);
  await Promise.all([saved(B, 'film.mp4', film), saved(C, 'film.mp4', film)]);
  assert((await state(D, 'film.mp4')) === 'receiving', 'the slow device is still at it');
  await A.screenshot({ path: path.join(OUT, 'group-desktop.png') });
  await D.evaluate(() => window.ezxfer.dropConnection(true));
  assert(await A.evaluate(() => window.ezxfer.connected), 'the others stay connected');
  await D.evaluate(() => { window.__writeRate = 0; });
  await saved(D, 'film.mp4', film);
  assert((await D.evaluate(() => window.ezxfer.resumes)) >= 1, 'resumed');
  await row(A, 'outList', 'film.mp4').locator('.status', { hasText: 'Sent to 3 of 3' }).waitFor();
  ok('a latecomer gets what is offered to everyone; a slow device that drops out resumes and delays nobody');

  // ---------- the sender drops while sending to several ----------
  for (const p of [B, C, D]) await p.evaluate(() => { window.__writeRate = 2e6; });
  await A.setInputFiles('#fileInput', file('again.mp4', film));
  await Promise.all([B, C, D].map((p) => accept(p, 'again.mp4')));
  for (const p of [B, C, D]) await p.waitForFunction(() => (window.ezxfer.transfers().find((t) => t.name === 'again.mp4') || {}).bytes > 1e6);
  await A.evaluate(() => window.ezxfer.dropConnection(false));
  for (const p of [B, C, D]) await p.evaluate(() => { window.__writeRate = 0; });
  await Promise.all([B, C, D].map((p) => saved(p, 'again.mp4', film)));
  ok('the sender drops and resumes with all three; all copies identical');

  // ---------- declining, withdrawing ----------
  await A.setInputFiles('#fileInput', file('maybe.txt', Buffer.from('x')));
  await row(B, 'inList', 'maybe.txt').getByRole('button', { name: 'Decline' }).click();
  await row(A, 'outList', 'maybe.txt').locator('.part', { hasText: 'Ben' }).locator('.st-err', { hasText: 'declined' }).waitFor();
  assert((await state(C, 'maybe.txt')) === 'offered', 'still open for Carla');
  await row(A, 'outList', 'maybe.txt').getByRole('button', { name: 'Stop sharing' }).click();
  await row(C, 'inList', 'maybe.txt').locator('.st-err', { hasText: 'Cancelled' }).waitFor();
  let E = await device('E', link);
  await connectedTo(E, 4);
  await row(E, 'inList', 'film.mp4').waitFor();
  assert(!(await offered(E, 'maybe.txt')), 'a withdrawn file is not offered to newcomers');
  ok('one device declining changes nothing for the others; "Stop sharing" withdraws a file for all');

  // ---------- a device reloads in the middle of a transfer: offered again ----------
  await E.evaluate(() => { window.__writeRate = 1.5e6; });
  await accept(E, 'film.mp4');
  await E.waitForFunction(() => window.ezxfer.transfers().find((t) => t.name === 'film.mp4').bytes > 2e6);
  E.once('dialog', (d) => d.accept());
  await E.reload();
  await row(E, 'inList', 'film.mp4').waitFor();
  await accept(E, 'film.mp4'); await saved(E, 'film.mp4', film);
  ok('a device that reloads mid-transfer is offered the file again');

  // ---------- closing the group ----------
  await A.uncheck('#groupToggle');
  for (const p of [A, B, C, D, E]) await p.waitForFunction(() => window.ezxfer.group === 'closed');
  assert(await A.isHidden('#qr'), 'no code to join with');
  const X = await device('X', link);
  await X.locator('.toast', { hasText: 'closed to new devices' }).waitFor();
  await D.reload();
  await connectedTo(D, 4);
  assert((await D.evaluate(() => window.ezxfer.group)) === 'closed', 'Dora is back in the closed group');
  await X.context().close();
  // tab closed, link opened again in the same browser: a new page, but the same device
  const eCtx = E.context();
  await E.close();
  await connectedTo(B, 3);
  E = await eCtx.newPage(); watch(E, 'E again');
  await E.goto(link);
  await E.waitForFunction((s) => window.ezxfer && window.ezxfer.session === s, new URL(link).searchParams.get('s'));
  await connectedTo(E, 4); await connectedTo(B, 4);
  // the group outlives the device that opened it
  await A.context().close();
  for (const p of [B, C, D, E]) await connectedTo(p, 3);
  const later = randomBytes(100000);
  await chip(B, 'Everyone').click();
  await B.setInputFiles('#fileInput', file('later.bin', later));
  await Promise.all([C, D, E].map((p) => accept(p, 'later.bin')));
  await Promise.all([C, D, E].map((p) => saved(p, 'later.bin', later)));
  ok('closed, the group takes back its own devices but nobody new, and carries on without its opener');
  const wide = await D.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  assert(wide <= 0, `no horizontal overflow on a phone (${wide}px)`);
  await D.screenshot({ path: path.join(OUT, 'group-phone.png'), fullPage: true });

  // ---------- a closed group that shrinks to two is an ordinary session again ----------
  await E.click('#leaveBtn');
  await connectedTo(B, 2);
  assert((await B.evaluate(() => window.ezxfer.group)) === 'closed' && await B.isVisible('#myName'), 'three left: still a group');
  await C.evaluate(() => window.ezxfer.dropConnection(false));  // losing the connection is not leaving
  await connectedTo(B, 1); await connectedTo(B, 2);
  assert((await B.evaluate(() => window.ezxfer.group)) === 'closed', 'still a group');
  await D.context().close();  // tab closed: might be a reload, so it takes a moment
  for (const p of [B, C]) {
    await p.waitForFunction(() => window.ezxfer.group === 'pair', null, { timeout: 25000 });
    assert(await p.isHidden('#devices') && await p.isHidden('#targets'), 'no device list, name field or choice of receivers');
    await p.waitForFunction((name) => document.getElementById('pillText').textContent === 'Connected' &&
      document.getElementById('peerName').textContent === name, THIS_COMPUTER);
  }
  const two = randomBytes(200000);
  await C.setInputFiles('#fileInput', file('just-us.bin', two));
  await accept(B, 'just-us.bin'); await saved(B, 'just-us.bin', two);
  await C.click('#leaveBtn');
  await B.waitForFunction(() => document.getElementById('pillText').textContent === 'Waiting for device');
  assert(await B.isHidden('#devices'), 'alone: no name field either');
  // someone who had left comes back: a group again, with everyone in it
  const F = await eCtx.newPage(); watch(F, 'E returns');
  await C.goto(link);
  await connectedTo(C, 1);
  await F.goto(link);
  for (const p of [B, C, F]) { await connectedTo(p, 2); assert((await p.evaluate(() => window.ezxfer.group)) === 'closed', 'a closed group again'); }
  await B.setInputFiles('#fileInput', file('welcome-back.bin', two));
  for (const p of [C, F]) { await accept(p, 'welcome-back.bin'); await saved(p, 'welcome-back.bin', two); }
  ok('a member that returns after the group shrank to two is let in again');
  ok('a closed group with two devices left turns into an ordinary session; a dropped connection does not count as leaving');
  for (const p of [B, C, E]) await p.context().close();

  // ---------- back to two devices ----------
  const P = await device('P', home);
  await P.check('#groupToggle');
  const Q = await device('Q', await joinAddress(P));
  await connectedTo(P, 1);
  await P.setInputFiles('#fileInput', file('for-the-group.txt', Buffer.from('x')));
  await row(Q, 'inList', 'for-the-group.txt').waitFor();
  // the name given in a group stays there: with two devices there is no field to change it
  const shownName = (page, name) => page.waitForFunction((n) => window.ezxfer.peers()[0].name === n, name);
  await rename(P, 'Paula');
  await shownName(Q, 'Paula');
  await P.uncheck('#groupToggle');
  await Q.waitForFunction((name) => window.ezxfer.group === 'pair' && document.getElementById('peerName').textContent === name, THIS_COMPUTER);
  await P.check('#groupToggle');
  await shownName(Q, 'Paula');
  await rename(P, '');  // emptied: back to the device type
  await Q.waitForFunction((name) => window.ezxfer.peers()[0].name.startsWith(name), THIS_COMPUTER);
  assert((await P.inputValue('#myName')) === THIS_COMPUTER, 'the field shows it');
  await rename(P, 'Paula');
  await P.uncheck('#groupToggle');
  await Q.waitForFunction(() => window.ezxfer.group === 'pair');
  const code = await joinAddress(P);
  await Q.context().close();
  await P.waitForFunction(() => !window.ezxfer.connected);
  const R = await device('R', code);
  await connectedTo(R, 1); await connectedTo(P, 1);
  await R.waitForFunction((name) => document.getElementById('peerName').textContent === name, THIS_COMPUTER);
  await new Promise((r) => setTimeout(r, 300));
  assert(!(await offered(R, 'for-the-group.txt')), 'what was offered to the group is not offered to someone else later');
  for (const p of [P, R]) await p.context().close();
  ok('with two devices, turning the group off gives an ordinary session again, without the names');

  // ---------- encrypted group ----------
  if (TLS) {
    const H = await device('H', home);
    await H.check('#groupToggle'); await H.check('#e2eToggle');
    await H.waitForFunction(() => window.ezxfer.group === 'open');
    const key = (await H.textContent('#keyText')).trim(), session = await H.evaluate(() => window.ezxfer.session);
    // two devices without the key are there first; they must not start talking to each other in the clear
    const K = [await device('K1', `${home}?s=${session}`), await device('K2', `${home}?s=${session}`)];
    for (const p of K) await p.locator('#keyDialog[open]').waitFor();
    for (const p of [H, ...K]) assert(!(await p.evaluate(() => window.ezxfer.connected)), 'nobody talks without the key');
    const L = await device('L', await H.evaluate(() => window.ezxfer.joinLink));
    await connectedTo(H, 1); await connectedTo(L, 1);
    for (const [i, p] of K.entries()) {
      await p.fill('#keyInput', key);
      await p.click('#keyForm button.primary');
      await connectedTo(p, 2 + i);
    }
    for (const p of [H, L, ...K]) { await connectedTo(p, 3); assert(await p.evaluate(() => window.ezxfer.encrypted), 'encrypted with all'); }
    const MARK = 'GROUP-SECRET-', plans = Buffer.concat([Buffer.from(MARK.repeat(1000)), randomBytes(2 * 1024 * 1024)]);
    await K[0].setInputFiles('#fileInput', file('group-plans.pdf', plans));
    await Promise.all([H, L, K[1]].map((p) => accept(p, 'group-plans.pdf')));
    await Promise.all([H, L, K[1]].map((p) => saved(p, 'group-plans.pdf', plans)));
    for (const p of [H, L, ...K]) {
      const leaks = await p.evaluate((n) => window.__leaks(n), [MARK, 'group-plans', key, key.replace(/-/g, '')]);
      assert(leaks.length === 0, 'found on the wire: ' + leaks);
      const types = new Set((await p.evaluate(() => window.__sent())).filter((t) => typeof t === 'string'));
      assert([...types].every((t) => ['sealed', 'mode', 'ping', 'options'].includes(t)), 'text frames: ' + [...types]);
    }
    // a box sealed for one device doesn't open on another that has the same key
    const before = await L.evaluate(() => window.ezxfer.rejected);
    const box = await K[0].evaluate(async () => {
      const h = window.ezxfer.peers()[0].slot;
      return (await Promise.all(window.__frames.out)).find((f) => typeof f === 'string' && f.startsWith(h + '{"type":"sealed"'));
    });
    await L.evaluate((b) => window.__sock.onmessage({ data: window.ezxfer.peers().at(-1).slot + b.slice(1) }), box);
    await L.waitForFunction((n) => window.ezxfer.rejected === n + 1, before);
    ok('encrypted group: joining by link and by code; only sealed boxes on every device’s wire, each for one receiver');
    for (const p of [H, L, ...K]) await p.context().close();
  }

  // ---------- --max-devices ----------
  for (const max of [12, 2]) {
    const p2 = await freePort();
    const srv = spawn(BIN, ['-p', String(p2), '--quiet', '--max-devices', String(max), ...certArgs], { stdio: 'inherit' });
    try {
      await new Promise((r) => setTimeout(r, 300));
      const base = `${SCHEME}://127.0.0.1:${p2}/`, M = await device('M', base);
      if (max === 2) {
        assert(await M.isHidden('#groupBox'), 'no group option when the server allows only two devices');
      } else {
        await M.check('#groupToggle');
        assert((await M.textContent('#groupHint')).includes('Up to 12 devices'), 'limit shown');
        // twelve pages; the last ones have addresses beyond "9"
        const pages = [M];
        for (let i = 1; i < max; i++) pages.push(await device('M' + i, `${base}?s=${await M.evaluate(() => window.ezxfer.session)}`));
        for (const p of pages) await connectedTo(p, max - 1);
        const data = randomBytes(1500000), last = pages.at(-1), before = pages.at(-2);
        await last.setInputFiles('#fileInput', file('to-all.bin', data));
        await Promise.all([M, before].map((p) => accept(p, 'to-all.bin')));
        await Promise.all([M, before].map((p) => saved(p, 'to-all.bin', data)));
        await Promise.all(pages.slice(1).map((p) => p.context().close()));
      }
      await M.context().close();
    } finally { srv.kill('SIGTERM'); }
  }
  ok('--max-devices: groups beyond ten devices, or none at all');

  const real = errors.filter((e) => !/WebSocket|ERR_CONNECTION|Failed to load resource/.test(e));
  assert(real.length === 0, 'no page errors:\n' + real.join('\n'));
  ok('no JavaScript errors in any page');
} catch (e) {
  console.error(e);
  console.error('page errors:', errors);
  process.exitCode = 1;
} finally {
  await browser.close();
  server.kill('SIGTERM');
}
console.log(`group tests: ${passed} passed${process.exitCode ? ', FAILED' : ''} (screenshots in ${OUT})`);
