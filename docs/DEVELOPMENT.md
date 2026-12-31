# Plopp — developer guide

How the code fits together, and what to know before changing it. User-facing docs are in the [README](../README.md).

## Big picture

```
 browser A ──WebSocket──▶ Plopp (C) ──WebSocket──▶ browser B
 (web/index.html)        sessions + relay         (web/index.html)
```

- **The server** (`src/`) serves the page and relays WebSocket messages between the devices of a *session*: two, or up to `--max-devices` in a group. It doesn't understand files. Its own messages are `hello`, `peer`, `options`, `error` and `pong`.
- **The page** (`web/index.html`) implements everything else: offers, flow control, resume, the save paths and the UI. All devices run the same code.
- **The service worker** (`web/sw.js`) streams downloads to disk where there is no save dialog.
- **`web/e2e.js`** holds all cryptography, for the optional end-to-end encryption. **`web/qr.js`** draws the page's QR code. **`web/check.js`** checksums files so damage is caught.

## Build

`make` turns the web files into C headers with `tools/embed.c` (`build/index_html.h`, `build/sw_js.h`, …), then compiles everything into `plopp`. OpenSSL is linked when `pkg-config` finds it; `TLS=0` or `TLS=1` overrides that. `src/tls.c` compiles to stubs without `-DPLOPP_TLS`.

| File | Role |
|---|---|
| `src/main.c` | Option parsing → `server_config` → `server_run()` |
| `src/server.c` | Event loop, connections, sessions, HTTP routes, relay, startup banner |
| `src/room.c/.h` | Who is in a session, who may join, when a group ends; no I/O, time is passed in |
| `src/redirect.c` | The page that `--redirect-page` keeps in another server's web root |
| `src/proto.c` | Pure parsing: HTTP request head, query strings, WebSocket frames (unit-tested) |
| `src/tls.c` | OpenSSL behind a tiny non-blocking API (`tls_read/write/handshake/pending`) |
| `src/sha1.c` | SHA-1 + Base64 for the WebSocket handshake and device ids |
| `web/index.html` | The whole app: HTML, CSS and one IIFE script |
| `web/sw.js` | Service worker for streamed downloads |
| `web/e2e.js` | End-to-end encryption: keys, key derivation, sealing and opening |
| `web/qr.js` | QR encoder (byte mode, versions 1–40) for the page's QR code |
| `web/manifest.webmanifest`, `web/icon.*` | Make the page installable as an app. `icon.png` is `icon.svg` without rounded corners, 512×512: the system cuts its own shape |
| `web/check.js` | CRC32 per 1 MB chunk, file fingerprint, read-back check |
| `tools/embed.c` | Turns a file into a C byte array at build time |
| `tests/` | Unit, QR reference, integration and browser tests (see [Tests](#tests)) |
| `docs/` | This guide, how to run behind a web server, and the README screenshots |

## Server (`src/server.c`)

**Event loop.** A single thread runs `poll()` over the listening socket and up to `MAX_CONNS` connections. Each round:
- builds the poll set (`POLLIN` unless backpressured, `POLLOUT` if output is pending);
- reads, parses and relays, then flushes;
- once a second, calls `housekeeping()`: idle HTTP timeouts, WebSocket pings, and expiring empty sessions.

There are no threads and no locks.

**A connection** (`conn`) has an input buffer, an output buffer (`buffer` with a consumed-prefix offset) and a fragment buffer, and goes through these stages:

1. `accept_new()`
2. With TLS only: `TS_DETECT` → `TS_HANDSHAKE` → `TS_READY`, in `tls_progress()`. Detect peeks at the first byte: `0x16` is a TLS ClientHello, anything else is plain HTTP, which gets a 301 to `https://`.
3. `handle_http()` → route:
   - `/` serves the pre-rendered page
   - `/sw.js`, `/e2e.js`, `/manifest.webmanifest`, `/icon.png`, … serve the files in the `ASSETS` table (also listed in the Makefile)
   - `/ws` upgrades the connection: `ws_upgrade()`
   - `/health`
4. `handle_ws()`: parse frames, answer `ping`/`options`/`close`, reassemble fragments, and `relay()` everything else to the device it's addressed to.
5. `conn_free()` → `session_detach()`, which tells the others `peer {connected:false}`.

**Cipher.** The relay decrypts and encrypts every byte, so on a small machine the cipher decides the speed. By default `prefer_cipher()` times AES-256-GCM and ChaCha20-Poly1305 at startup and prefers ChaCha20 where it is faster: on processors without AES instructions, e.g. a Raspberry Pi 2 (36 against 10 MB/s). `--cipher aes` or `--cipher chacha` skips that; the startup banner shows the choice.

All socket I/O goes through `io_read()` / `io_write()`, which hide plain versus TLS. `poll()` can't see data OpenSSL has already decrypted, so the loop forces a read when `tls_pending()` is non-zero.

**Addressing.** Every message between devices starts with one character, the *slot* of the receiver: `'0' + n`, so slots beyond 9 are `:`, `;`, … up to `o` for `MAX_DEVICES` = 64. `relay()` replaces it with the sender's slot and passes the rest on **unchanged**. Messages for the server start with `{`, so a device can't fake a server message to another one.

**Backpressure.** The server stops reading from a session's devices while one of them has more than `OUT_HIGH_WATER` (4 MB) of unsent output. Combined with the page's ack window, memory stays bounded however large the file is. In a group that would let one slow device stall everyone, so there the limit is `OUT_HIGH_WATER_GROUP` (4 MB per device allowed in a group), which honest pages never reach: each sender keeps at most `GROUP_INFLIGHT` (4 MB) per receiver on the way. The buffers only grow that far when a receiver is slow, but a high `--max-devices` does mean more memory in the worst case.

**Sessions.** A session has a 6-character code and `--max-devices` slots, of which an ordinary session uses two at a time. Joins are handled in `ws_upgrade()`:
- `?s=CODE` joins an existing session; without it, a new session is created.
- `?c=<client id>` identifies the page. A join whose client id matches an occupied slot **replaces** that connection (closed with 4001), because the device reconnected before the server noticed the old connection died.
- The client id is as good as a password for the slot, so other devices never see it. They get a hash of it (`public_id()`), which also names the devices in the encryption.
- A device that left keeps its slot until a newcomer needs it; `free_slot()` reuses slots as late as possible.
- An empty session is kept for `--session-timeout` seconds, so devices can come back.

**Groups.** These rules are in `room.c`. `room.group` is `PAIR` (two devices), `GROUP_OPEN` (up to `--max-devices`; 2 turns groups off) or `GROUP_CLOSED` (only devices that were in it may return). Only the session's owner, the device that opened it, can change it, with `options`. Turning the group off with more than two devices connected closes it; with two or fewer it's an ordinary session again. `room_shrink()` does the same when devices leave a closed group. A device counts as gone at once if its user pressed Disconnect (close code 4000), after 15 s if its page was closed (1001, which a reload sends too), and after `--session-timeout` if its connection was lost: until then it must find the group as it was.

Members of a group are never locked out, as long as the session exists:
- `dev[].member` marks devices that were there while it was a group. If one returns to a group that shrank to two, the session becomes a closed group again.
- While the group is open, a newcomer can't take the place of a device that only lost its connection (`room_members()`).
- The page remembers its client id per group in `localStorage`. If a new tab is refused (`closed`, `full`), it joins again with that id: closing the tab and opening the link again leads back in.

**Join URL.** `public_origin()` builds the URL in `hello` and in the QR code:
- `--url`, if given;
- otherwise the request's `Host` header, if it looks like a host name (`plausible_host()`);
- otherwise the machine's LAN address from `lan_address()`, which prefers 192.168/16, then 10/8, then 172.16/12. That also applies when the page was opened via `localhost`.

**Running under a path.** A reverse proxy may serve Plopp at `https://host/plopp/` and strip the prefix, so the server never sees it. The page therefore uses only addresses relative to itself (scripts, `ws`, `sw.js`, `dl/…`): never write one with a leading `/`. The service worker's scope is the path too.

**Redirect page.** `--redirect-page FILE` writes a page that leads to Plopp, once the port is open, and deletes it on a clean stop (SIGINT, SIGTERM or SIGHUP). `redirect.c` only replaces files that start with its marker comment, and only deletes the file if its content is exactly what it wrote. Without `--url`, a script keeps the host name the visitor used; the LAN address in the link is the fallback without scripts.

**HTTPS.** HTTPS is enabled by `--cert` (a PEM certificate or chain, leaf first) and `--key`, which defaults to the certificate file. The server accepts TLS 1.2 or newer. A plain request on the TLS port gets a redirect.

For trying HTTPS by hand without mkcert, use a self-signed certificate:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
  -subj /CN=plopp -addext "subjectAltName=IP:192.168.1.20,DNS:localhost" \
  -keyout key.pem -out cert.pem
```

Browsers make you click through a warning for it. They also behave differently with a certificate they don't trust:
- Safari may still refuse the WebSocket;
- Chrome won't register the service worker, so Android falls back to browser storage.

**Build id.** The server hashes (FNV-1a) the served page and scripts at startup. `{{VERSION}}` and `{{BUILD}}` are substituted once, in `render_page()`. `hello` carries the build id; a page with a different one reloads itself. That's why a page left open across an upgrade never speaks an old protocol.

## Protocol

The server relays everything between the devices. It only looks at the messages it sends or answers itself. Two devices or many, the protocol is the same: each pair of devices does its own handshake and transfers.

- **From the server:**
  - `hello {session, url, version, build, id, slot, owner, group, e2e, max}` (`max`: `--max-devices`; `id` and `slot`: the receiving device's own)
  - `peer {connected, slot, id}`
  - `options {group, e2e}`: the session's options changed (`group`: `pair`, `open` or `closed`)
  - `error {code, message}` (`not_found`, `full`, `closed`, `busy`)
  - `pong`, the reply to the page's `{"type":"ping"}`
- **To the server:** `ping`, and from the owner `options {group, e2e}` (booleans; this exact key order, it's matched as text). `e2e` tells joining devices right away that they need a key.
- **Between the devices** (JSON text, after the slot character):
  - `info {name, instance}`
  - `picking {active, what}` (`what` is `open` or `save`)
  - `offer {id, name, size, mime}`
  - `accept {id, offset}`
  - `decline {id}`
  - `cancel {id, from, reason?}` (`from` is `sender` or `receiver`; a receiver whose check failed says why)
  - `ack {id, bytes}`
  - `eof {id, crc}` (`crc`: the file's fingerprint, see [Integrity](#integrity))
  - `done {id}`
- **File data:** binary messages, see below.
- **Handshake:** `mode {e2e, check}`, sent by each two devices whenever they meet. Nothing else goes to the other device until both agree; see [Encryption](#end-to-end-encryption).

The flows:

```
sender                         receiver
offer {id,name,size,mime}  ─▶  (Accept / Decline shown)
                           ◀─  accept {id, offset:0}        (or decline)
binary [id|offset|data]... ─▶  written in order; ack {id,bytes} every 1 MB
eof {id, crc}              ─▶  check, finish, read back, done {id}
```

- **Transfer ids** are chosen by the sender, unique per page load, and start at a random value. A file sent to several devices is a separate transfer, with its own id, to each. The receiver keys transfers as `peer id:id`.
- **Binary messages** are, after the slot character, a 12-byte big-endian header (`u32` id, `u64` offset) plus up to 1 MB of data. The receiver ignores any chunk whose offset isn't exactly the number of bytes it has received.
- **Chunks** start at multiples of 1 MB, and each is 1 MB except the last; the receiver rejects anything else, since the checksums are per chunk.
- **Resume:** when the same device (same client id) reconnects, each side replays what may have been lost: offers, cancels, declines and dones. The receiver sends `accept {offset: bytes received}`, and the sender continues from there. Leftover data from before the drop fails the offset check and is dropped.
- **`info {instance}`** tells a reloaded peer page apart from a reconnected one. Transfers with a reloaded page fail, since its files and partial downloads are gone.
- **`picking {active, what}`:** a file picker (`open`) or save-location prompt (`save`) is open. The other device shows "Choosing files…" or "Choosing where to save…". A connection drop meanwhile isn't reported for up to 2 minutes (`PICK_GRACE`); any other drop is reported right away.

## End-to-end encryption

Optional, offered only on HTTPS pages (WebCrypto needs a secure context, and without TLS the page itself could be tampered with). It's off by default; the device that opened the session turns it on.

**Key.** 20 characters from a 32-symbol alphabet (100 bits), shown as `XXXXX-XXXXX-XXXXX-XXXXX`. The host's page makes it; it travels in the join link after `#k=` (browsers never send the fragment to a server), so the QR code is drawn by the page (`qr.js`), not the server. A device joining by typed code is asked to type it. Keys are kept in `sessionStorage` per session code, so reloads keep them.

**Crypto** (`e2e.js`, unit-tested in `tests/test_crypto.mjs`, `make test-js`):
- `E2E.channel(key, session, me, peer)` derives one AES-256-GCM key per direction with HKDF-SHA256 (salt `plopp e2e v1|<session>`, info `<from id>><to id>`). Non-extractable, kept in a closure. Separate directions mean a relay can't bounce a device's own boxes back to it.
- A box is `iv (12) | ciphertext | tag (16)`, with a random IV each time. The additional data is `msg` for messages and the 12-byte header for file chunks, which ties each chunk to its transfer and offset.
- The key check is the sealed message `{"type":"key-check"}`.
- `seal()` returns an `E2E.Sealed`, a type nothing else can create.

**Handshake.** When a device appears, each side sends `mode {e2e, check}`: whether it encrypts, plus a key check if it does. Then:
- neither encrypts → plaintext session (unless the server says the session needs a key: then devices that don't have it yet ask for it instead of talking to each other in the clear);
- the peer encrypts and we have no key → the key dialog, which verifies the typed key against the peer's check before using it;
- both encrypt and the peer's check opens with our key → encrypted session;
- otherwise the encrypting side waits ("Waiting for the other device to enter the key"). It never falls back to plaintext.

**On the wire** (all in `index.html`, section *talking to the network*):
- `inClear()` sends only `ping`, `options` and `mode`.
- `wire()` sends everything else, to one device. In an encrypted session it throws on anything that isn't an `E2E.Sealed`. Messages go as `{"type":"sealed","box":<base64>}`, chunks as header + box.
- `receive()` handles every incoming frame in order. Server messages and `mode` are plaintext; everything else is dropped until the handshake is done, and in an encrypted session unless it opens with the peer's key.

**What it protects.** File contents, names, exact sizes and all other messages, against the relay and anything between it and the browsers (e.g. a TLS-terminating proxy). The page itself still comes from the server, so this does not protect against a server that serves a modified page. The server can still see timing and approximate sizes, and can drop or delay messages. In a group all devices share the key: it keeps the server out, but doesn't separate the devices from each other.

## Integrity

Nothing in the protocol assumes the data arrives intact; it's checked (`web/check.js`, unit-tested in `tests/test_check.mjs`):
- The sender computes the CRC32 of every 1 MB chunk it reads, and sends the **fingerprint** (the CRC32 of all chunk CRCs, in order) with `eof`.
- The receiver computes the CRC32 of every chunk it accepts. At `eof` it enters `checking`, compares fingerprints (damage on the way: "Damaged on the way"), finishes the file, then **reads it back** where it can (save dialog via `handle.getFile()`, browser storage, memory) and checks every chunk again (damage while writing: "The saved file is damaged"). Only then does it send `done` and show "Received".
- Failures are sent with `cancel {reason}`, so the sender shows the same message.
- Streamed downloads (service worker) can't be read back: there the check ends at what was handed to the download.

CRC32 rather than SHA-256: it works without HTTPS (WebCrypto doesn't) and catches accidental damage reliably; deliberate tampering is what end-to-end encryption is for. It runs at about 1 GB/s.

## Page (`web/index.html`)

It's one IIFE, in sections marked `// ---------- name ----------`.

**Connection.**
- `connect()` / `socketLost()`: reconnect with backoff to the same session. Running transfers pause meanwhile.
- `wakeUp()`: on returning to the page (visibility, focus, `pageshow`), reconnect or run `checkAlive()`. That's a `ping` the server answers; a socket without an answer within 3 s is replaced. There's also a check after 15 s of silence.
- The client id lives in `sessionStorage`, so a tab the phone reloads gets its session slot back. Transfer ids start at a random value, so a reloaded page can't collide with ids the peer remembers.
- Files picked while disconnected are offered once the peer is back.
- `peers` holds what we know about each other device (`newPeer()`): slot, handshake, encryption channel, send queue. In an ordinary session it has at most one entry; a different device joining replaces it. In a group, devices that drop out stay in it so their transfers can go on.
- `showState()` updates everything on screen about the session and its devices.
- `receive()` takes every incoming frame in order (see [Encryption](#end-to-end-encryption)) and dispatches to `onServerMessage()`, `onMode()`, `onPeerMessage()` or `onChunk()`. Peer messages are sent with `toPeer()`.

**Transfers** are plain objects in `outgoing` (by id) and `incoming` (by `peer id:id`), each with one device (`t.peer`). A file we offer is a *share*, with a transfer (`parts`) per receiver and one row on screen. `share.all` means it was offered to everyone in a group: `peerReady()` offers it to newcomers too, until it's withdrawn. Transfer states:

```
outgoing: offered ─▶ sending ─▶ finishing ─▶ done
incoming: offered ─▶ saving ─▶ receiving ─▶ checking ─▶ done
          (any active state ─▶ declined | cancelled | failed, via endOut()/endIn();
           a transfer that has ended stays ended)
```

- `OUT_ACTIVE` and `IN_ACTIVE` list the states in which a transfer can still change.
- `paused` is a flag, not a state: the transfer waits for a reconnect (`pauseActive()`, `resumeWithPeer()`).

**Sending.** Each device has its own `pump()`, which sends one transfer at a time, so a slow receiver doesn't delay the others. Each chunk is read (`file.slice().arrayBuffer()`), checksummed, sealed with encryption, and sent as header + data. A file that can't be read any more (deleted, access revoked) fails the transfer there. The loop pauses while 16 MB are unacknowledged (`MAX_INFLIGHT`; 4 MB in a group). It's woken by acks (`kickPump()`), **not by timers**, because browsers throttle timers in background tabs.

**Receiving.** `acceptIncoming()` picks the first writer that works. All have the same `write/close/abort` interface; `close()` may return the finished file, which the page then saves with `download()`:

1. `showSaveFilePicker()`: desktop Chrome/Edge, in a secure context (HTTPS or `localhost`);
2. `streamWriter()`: the service worker, in a secure context that isn't iOS. That means Android and desktop Firefox. iOS is excluded because WebKit doesn't reliably turn such a stream into a download, and a transfer that "completes" without a file would be worse than the fallbacks. If the download doesn't start within 5 s, the page falls back to the next.
3. `storageWriter()`: the site's private storage on disk (OPFS), in a secure context with `createWritable()` and room for the file. That means iPhone, iPad and Safari over HTTPS. Chunks are written as plain copies (some browsers mishandle views into larger buffers). Files stay there while their page is open (for Save again and Open): each page holds a Web Lock per file, and a page that loads deletes the files no page holds. If there isn't room, a large file goes to memory with a warning.
4. `memoryWriter()`: everything else, mostly plain HTTP. Every 64 MB the pieces are joined into a Blob, which Chrome can move out of the page's memory; other browsers, iOS above all, keep it all in memory and may kill the tab for files of several GB. So where nothing but memory is available (`memoryOnly`), offers over 1 GB show a warning and accepting asks first.

Writes are chained on `t.chain`; acks are sent after each write.

**Service worker** (`web/sw.js`). The page registers a download (name, size, type) and passes a `MessagePort`, then opens `dl/<random>` in a hidden iframe (no file name in the URL, in case the request reaches the server). The worker answers that request with a streaming `Response` fed through the port. Each chunk is acknowledged only when the download has room, which is how backpressure reaches the sender. The page pings the worker every 10 s while a download is open, to keep it alive. The worker must stay a separate file next to the page: browsers don't register inline service workers, and its scope must cover `dl/`.

**Rendering.** `render(t)` marks a row dirty; `draw(t)` redraws it at most once per animation frame.

**Other parts:**
- `openFile()`: the "Open" button on received files, for files saved through the dialog (read back with `handle.getFile()`), kept in storage or held in memory. Only for types the browser shows without running anything from the file (`VIEWABLE`): an opened `blob:` URL has this page's origin, so HTML or SVG could run scripts on it. Streamed downloads can't be opened; the page doesn't learn where they were saved.
- `setPicking()` / `setPeerPicking()` implement the "Choosing files…" and "Choosing where to save…" status:
  - **Start:** the file input's `click`, the desktop save dialog, or the start of a download. On Android, Chrome may ask for a save location there, depending on its settings.
  - **End:** `change` or `cancel`, or focus returning after the picker took it away.
  - **Download prompts:** the page can't know whether one will appear, so `maybeChoosingSaveLocation()` withdraws the announcement after 3 s unless the page was left.
- `updateWakeLock()` keeps the screen on while transfers are busy (or checking). The Wake Lock API needs a secure context; elsewhere, touch devices get a "keep this screen on" hint instead.
- The logo is drawn as inline SVG, so it needs no font. `dropO()` lets its "o" drop when a file has arrived (not with reduced motion). `playPlopp()` adds the sound, generated with Web Audio. Browsers keep it silent until the first click or key press (`unlockSound()`).
- `window.plopp` exposes state (including `encrypted` and `rejected`) and fault injection (`dropConnection`, `freezeConnection`) **for the tests only**.

## Tests

```sh
make test   # everything; the TLS suites too when built with TLS
```

| Suite | Tool | What it covers |
|---|---|---|
| `tests/test_unit.c` | C, ASan/UBSan | `proto.c`, `sha1.c`, `room.c` (with a made-up clock, so the time limits are tested exactly) |
| `tests/engines.mjs` | Firefox, WebKit or Safari with Chromium as the other device | transfers with drops, files on disk, reload, closed tab, groups, encryption, the fallbacks iPhones use. Run with `make test-firefox`, `make test-webkit` (Linux) or `make test-safari` (macOS); not part of `make test`, as it needs those browsers and their WebDriver programs |
| `tests/test_qr_reference.py` | python-qrcode, jsQR | `qr.js` output bit for bit, plus decodability |
| `tests/test_crypto.mjs` | `node --test` | `e2e.js`: keys, derivation, sealing, tampering, key checks |
| `tests/test_qr_js.mjs` | `node --test` | `qr.js`: capacities, structure, levels and masks, its SVG |
| `tests/test_check.mjs` | `node --test` | `check.js`: CRC32 against zlib, fingerprints, read-back |
| `tests/test_integration.py` | Python stdlib | Black-box HTTP/WebSocket against the binary; `--tls` runs it over verified TLS |
| `tests/e2e.mjs` | Playwright | Desktop page + emulated iPhone + Android, real transfers; `--tls` too |
| `tests/e2e_group.mjs` | Playwright | Group sessions with up to five pages; `--tls` too |

`tests/browser.mjs` holds what both browser suites share: the browser, certificates, page mocks and helpers.

Test-only dependencies: the `openssl` CLI, `pip install qrcode`, and `cd tests && npm install && npx playwright install chromium`. Suites whose tools are missing are skipped.

What the suites cover, beyond the basics:
- **Unit:**
  - SHA-1/Base64 vectors, the RFC 6455 examples and all frame-length encodings;
  - unmasking checked against the byte-wise definition at every length and alignment;
  - HTTP and query parsing.
- **QR:** about 190 symbols across versions 1–40, all ECC levels and masks, matched module for module against python-qrcode and decoded by jsQR.
- **Integration** (plain and `--tls`):
  - routes and errors;
  - sessions: join, full, not found, client-id takeover, empty-session timeout;
  - relay of text, binary and fragmented messages, and protocol violations;
  - a 64 MB transfer, and backpressure keeping server memory flat;
  - groups: ten devices each messaging every other, who may open and close them, slots, a slow device not stalling the rest;
  - `ping`/`pong`, the build id, the Host-header check and command-line options;
  - the redirect page: written, removed, replaced after a crash, other files left alone.
  - **TLS only:** the redirect, untrusted clients, garbage and abandoned handshakes, combined and invalid PEM files.
- **E2E** (plain and `--tls`):
  - QR scan → join; transfers both ways on every save path, with byte-for-byte checks;
  - empty files, multiple files, decline and cancel;
  - streamed downloads on Android;
  - resume after the sender or the receiver drops;
  - choosing files and save locations versus real disconnects;
  - dead-connection detection, phone reloads, unreadable files;
  - damage injected on the way and while saving, reported on both devices;
  - receiving into browser storage (HTTPS) or memory (HTTP) on an emulated iPhone, and the warning for huge offers;
  - opening received files, and no Open for HTML;
  - no reconnect messages on the device whose own picker caused the drop;
  - wake lock, background-tab throttling;
  - running under a path behind a reverse proxy, and arriving through the redirect page;
  - session full or stale, server upgrade and restart, layout.
  - **TLS only, encryption:** every frame each page sends and receives is recorded and searched for file contents, names and the key (a plaintext session is the control); joining by QR and by typed code with a wrong and right key (and the key field's formatting); the copy button; injected, forged and reflected messages dropped; resume and reload.
- **Groups** (`e2e_group.mjs`): sending to everyone and to chosen devices, latecomers, slow, dropping, reloading and declining devices, withdrawing files, closing the group, going back to two devices; with `--tls`, an encrypted group whose traffic is searched for names, contents and the key.

Useful patterns already used in the suites:

- **Simulating a phone:**
  - `phoneCtx.setOffline(true)` stops a page from reconnecting;
  - `dropConnection(true)` abandons the socket without closing it, so the server only notices when the device returns;
  - `freezeConnection()` makes the connection die silently.
- **The browser that runs the tests:**
  - It's launched with proxy variables removed. In some environments an HTTP proxy otherwise intercepts the WebSocket traffic.
  - With `--tls`, it trusts the throwaway certificate via `--ignore-certificate-errors-spki-list`. Chrome refuses service workers on untrusted certificates.
- **Background tabs:** test browsers never throttle timers, so throttling is emulated by overriding `setTimeout`. Only meaningful if something else (here a slowly writing receiver) fills the flow-control window.
- **Asserting on toasts:** they disappear after ~4 s, so wait for old ones to go before counting.

Servers started by the tests run with `--quiet`. To debug the server, run it yourself without that flag; it logs session events to stderr.

## Changing things

- **New message type:** handle it in `onPeerMessage()` and send it with `toPeer()` (encrypted automatically), and add it to the [protocol list](#protocol). The server needs no change unless the server itself must answer.
- **Binary format or other protocol changes:** all devices always run the same page, thanks to the build id. Old pages reload themselves, so there's no compatibility code to write.
- **Anything a reconnect might lose:** decide what `resumeWithPeer()` must replay, and make the receiving side idempotent: duplicate offers, cancels and dones must be ignored.
- **Server changes:** keep `proto.c` free of I/O and unit-test it there. Run the integration suite against an ASan build too:
  ```sh
  cc -fsanitize=address,undefined -DPLOPP_TLS -Ibuild src/*.c -lssl -lcrypto
  ```
- **New script:** add it to `SCRIPTS` in the `Makefile` and in `src/server.c`, and load it in `index.html`; it's then embedded, served and part of the build id.
- **Version:** bump `PLOPP_VERSION` in `src/server.c`. The build id changes on its own whenever the page or a script changes.
