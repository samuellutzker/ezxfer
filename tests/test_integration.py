#!/usr/bin/env python3
"""Black-box integration tests for the Plopp server (Python stdlib only).

Usage: python3 tests/test_integration.py ./plopp [--tls]

With --tls every test runs over HTTPS/WSS against a freshly generated
self-signed certificate (verified by the client), plus TLS-specific tests.
"""
import base64
import hashlib
import json
import platform
import re
import os
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./plopp")
TLS = "--tls" in sys.argv[2:]
SCHEME = "https" if TLS else "http"
CERT_DIR = tempfile.mkdtemp(prefix="plopp-cert-")
CERT, KEY = os.path.join(CERT_DIR, "cert.pem"), os.path.join(CERT_DIR, "key.pem")
PASSED = []
SESSION_TIMEOUT = 2  # seconds an empty session is kept in the main test server


def make_cert(cert, key, cn="plopp-test"):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-days", "2", "-subj", f"/CN={cn}",
                    "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
                    "-keyout", key, "-out", cert], check=True, capture_output=True)


def cert_args():
    return ["--cert", CERT, "--key", KEY] if TLS else []


def connect(port, timeout=5, tls=None):
    """TCP connection to the server, wrapped in verified TLS in --tls mode."""
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    if TLS if tls is None else tls:
        ctx = ssl.create_default_context(cafile=CERT)
        s = ctx.wrap_socket(s, server_hostname="127.0.0.1")
    return s


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Server:
    def __init__(self, *args):
        self.port = free_port()
        self.proc = subprocess.Popen([BIN, "-p", str(self.port), "--quiet", *cert_args(), *args])
        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.2).close()
                return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("server did not start")

    def rss_kb(self):
        # ps rather than /proc, which macOS doesn't have
        out = subprocess.run(["ps", "-o", "rss=", "-p", str(self.proc.pid)], capture_output=True, check=True)
        return int(out.stdout)

    def stop(self):
        self.proc.terminate()
        try:
            return self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            raise


def http(port, raw: bytes, timeout=5, tls=None):
    s = connect(port, timeout, tls)
    s.sendall(raw)
    data = b""
    while True:
        try:
            chunk = s.recv(65536)
        except (ConnectionResetError, ssl.SSLError):
            break
        if not chunk:
            break
        data += chunk
    s.close()
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin1").split("\r\n")
    status = int(lines[0].split()[1]) if lines and lines[0] else 0
    headers = {k.lower(): v.strip() for k, _, v in (l.partition(":") for l in lines[1:])}
    return status, headers, body


def get(port, path, host="127.0.0.1"):
    return http(port, f"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())


class WS:
    """Minimal RFC 6455 client. Messages for another device start with its slot
    (`to`: by default the last device that connected), received ones with the
    sender's (kept in `sender`); messages from the server start with "{"."""

    to = sender = None

    def __init__(self, port, path="/ws", host=None, timeout=10):
        self.sock = connect(port, timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        host = host or f"127.0.0.1:{port}"
        self.sock.sendall(
            f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode())
        self.buf = b""
        while b"\r\n\r\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("closed during handshake")
            self.buf += chunk
        head, _, self.buf = self.buf.partition(b"\r\n\r\n")
        assert head.startswith(b"HTTP/1.1 101"), head
        expect = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
        assert b"Sec-WebSocket-Accept: " + expect in head, head
        self.lock = threading.Lock()

    @staticmethod
    def frame(opcode, payload: bytes, fin=True, mask=True):
        b0 = (0x80 if fin else 0) | opcode
        n = len(payload)
        if n < 126:
            hdr = struct.pack("!BB", b0, (0x80 if mask else 0) | n)
        elif n < 65536:
            hdr = struct.pack("!BBH", b0, (0x80 if mask else 0) | 126, n)
        else:
            hdr = struct.pack("!BBQ", b0, (0x80 if mask else 0) | 127, n)
        if not mask:
            return hdr + payload
        key = os.urandom(4)
        # fast XOR via int arithmetic
        k = (key * (n // 4 + 1))[:n]
        masked = (int.from_bytes(payload, "big") ^ int.from_bytes(k, "big")).to_bytes(n, "big") if n else b""
        return hdr + key + masked

    def send_raw(self, data: bytes):
        with self.lock:
            self.sock.sendall(data)

    def send_server(self, s):
        self.send_raw(self.frame(0x1, s.encode()))

    def options(self, group=False, e2e=False):
        self.send_server(json.dumps({"type": "options", "group": group, "e2e": e2e}, separators=(",", ":")))

    def _addressed(self, b):
        return (chr(48 + (self.to or 0)) if not isinstance(self.to, str) else self.to).encode() + b

    def send_text(self, s):
        self.send_raw(self.frame(0x1, self._addressed(s.encode())))

    def send_json(self, obj):
        self.send_text(json.dumps(obj))

    def send_bin(self, b):
        self.send_raw(self.frame(0x2, self._addressed(b)))

    def _need(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(1 << 20)
            if not chunk:
                raise ConnectionError("closed")
            self.buf += chunk

    def recv_frame(self):
        self._need(2)
        b0, b1 = self.buf[0], self.buf[1]
        assert not (b1 & 0x80), "server frames must not be masked"
        n, off = b1 & 0x7F, 2
        if n == 126:
            self._need(4)
            n, off = struct.unpack("!H", self.buf[2:4])[0], 4
        elif n == 127:
            self._need(10)
            n, off = struct.unpack("!Q", self.buf[2:10])[0], 10
        self._need(off + n)
        payload = self.buf[off:off + n]
        self.buf = self.buf[off + n:]
        return b0 >> 7, b0 & 0x0F, payload

    def recv(self):
        """Next data message as (opcode, payload); returns (8, payload) on close."""
        while True:
            fin, op, payload = self.recv_frame()
            if op == 0x8 or payload[:1] == b"{":
                return op, payload
            if op in (0x1, 0x2):
                self.sender = payload[0] - 48
                return op, payload[1:]
            if op == 0x9:
                self.send_raw(self.frame(0xA, payload))

    def recv_json(self):
        op, payload = self.recv()
        assert op == 0x1, (op, payload[:100])
        msg = json.loads(payload)
        if msg.get("type") == "peer" and msg["connected"]:
            self.to = msg["slot"]
        return msg

    def expect_peer(self, connected, client_id=None):
        m = self.recv_json()
        assert m["type"] == "peer" and m["connected"] == connected and re.fullmatch("[0-9a-f]{24}", m["id"]), m
        if client_id:
            assert m["id"] == public_id(self.code, client_id), m
        return m

    def expect_closed(self):
        try:
            op, payload = self.recv()
            while op != 0x8:
                op, payload = self.recv()
            return struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else None
        except (ConnectionError, OSError):
            return None

    def close(self, code=1000):
        try:
            self.send_raw(self.frame(0x8, struct.pack("!H", code)))
        except OSError:
            pass
        self.sock.close()


def test(fn):
    def run(*a):
        fn(*a)
        PASSED.append(fn.__name__)
        print(f"  ok  {fn.__name__}")
    return run


def public_id(code, client_id):
    """How the server names a device to the others (its client id stays secret)."""
    return hashlib.sha1(f"{code}:{client_id}".encode()).hexdigest()[:24]


def join(port, code=None, client_id=None):
    """Connects and reads "hello" (kept in .hello)."""
    query = "&".join(q for q in (code and f"s={code}", client_id and f"c={client_id}") if q)
    w = WS(port, "/ws?" + query)
    w.hello = w.recv_json()
    w.code = w.hello.get("session")
    return w


def pair(port):
    a = WS(port)
    ha = a.recv_json()
    assert ha["type"] == "hello" and len(ha["session"]) == 6, ha
    b = WS(port, "/ws?s=" + ha["session"].lower())  # codes are case-insensitive
    hb = b.recv_json()
    assert hb["type"] == "hello" and hb["session"] == ha["session"], hb
    a.expect_peer(True)
    b.expect_peer(True)
    return a, b, ha["session"]


# ---------------------------------------------------------------- HTTP

@test
def http_index(srv):
    st, h, body = get(srv.port, "/")
    assert st == 200 and h["content-type"].startswith("text/html")
    assert int(h["content-length"]) == len(body)
    assert b"<title>Plopp</title>" in body and b"{{VERSION}}" not in body and b"v2.0.0" in body
    assert get(srv.port, "/index.html")[0] == 200


@test
def http_head(srv):
    st, h, body = http(srv.port, b"HEAD / HTTP/1.1\r\nHost: x\r\n\r\n")
    assert st == 200 and body == b"" and int(h["content-length"]) > 1000


@test
def http_page_files(srv):
    for path, marker in (("/sw.js", b"self.addEventListener"), ("/e2e.js", b"root.E2E"), ("/qr.js", b"root.QR"), ("/check.js", b"root.Check")):
        st, h, body = get(srv.port, path)
        assert st == 200 and h["content-type"].startswith("text/javascript") and marker in body, path
    st, h, body = get(srv.port, "/manifest.webmanifest")
    app = json.loads(body)
    assert st == 200 and h["content-type"] == "application/manifest+json" and app["name"] == "Plopp", h
    for icon in app["icons"]:
        st, h, body = get(srv.port, "/" + icon["src"])
        assert st == 200 and h["content-type"] == icon["type"] and body.startswith((b"<svg", b"\x89PNG")), icon
    # relative to the page, so the app also installs from under a path
    assert not any(a.startswith(("/", "http")) for a in [app["start_url"], app["scope"]] + [i["src"] for i in app["icons"]])
    assert get(srv.port, "/qr.svg?d=x")[0] == 404  # QR codes are drawn by the page: links with a key never reach the server


@test
def http_errors(srv):
    assert get(srv.port, "/nope")[0] == 404
    assert get(srv.port, "/../../etc/passwd")[0] == 404
    assert http(srv.port, b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")[0] == 405
    assert http(srv.port, b"BLAH\r\n\r\n")[0] == 400
    assert http(srv.port, b"GET / HTTP/1.1\r\nX: " + b"a" * 20000 + b"\r\n\r\n")[0] == 431
    assert get(srv.port, "/health")[2] == b"ok\n"
    # plain GET on /ws without upgrade headers
    assert get(srv.port, "/ws")[0] == 400
    st, h, _ = http(srv.port, b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                              b"Sec-WebSocket-Key: abc\r\nSec-WebSocket-Version: 8\r\n\r\n")
    assert st == 426 and h["sec-websocket-version"] == "13"


@test
def http_split_request(srv):
    """A request arriving in small pieces is still parsed."""
    s = connect(srv.port)
    for piece in [b"GE", b"T /hea", b"lth HTTP/1.1\r\n", b"Host: x\r\n", b"\r\n"]:
        s.sendall(piece)
        time.sleep(0.05)
    data = b""
    while chunk := s.recv(4096):
        data += chunk
    assert data.startswith(b"HTTP/1.1 200") and data.endswith(b"ok\n")


# ---------------------------------------------------------------- WebSocket sessions

@test
def ws_hello_url(srv):
    a = WS(srv.port)
    h = a.recv_json()
    # localhost Host header -> URL uses a LAN address and the server port
    assert h["url"].startswith(SCHEME + "://") and h["url"].endswith(f":{srv.port}/?s={h['session']}"), h
    a.close()
    # A non-local Host header is kept as-is (e.g. reached via LAN IP or hostname)
    b = WS(srv.port, host="my-pc.lan:1234")
    assert b.recv_json()["url"].startswith(SCHEME + "://my-pc.lan:1234/?s=")
    b.close()
    # anything that isn't a plausible host name is ignored (it would end up in JSON and the QR code)
    c = WS(srv.port, host='evil"host')
    url = c.recv_json()["url"]  # still valid JSON
    assert "evil" not in url and url.endswith(f":{srv.port}/?s=" + url.split("?s=")[1]), url
    c.close()


@test
def ws_relay_text_and_binary(srv):
    a, b, _ = pair(srv.port)
    a.send_json({"type": "offer", "id": 1, "name": "ü.txt", "size": 3})
    assert b.recv_json() == {"type": "offer", "id": 1, "name": "ü.txt", "size": 3}
    b.send_json({"type": "accept", "id": 1})
    assert a.recv_json() == {"type": "accept", "id": 1}
    for size in (0, 1, 125, 126, 65535, 65536, 1 << 20):
        payload = os.urandom(size)
        a.send_bin(payload)
        assert b.recv() == (0x2, payload)
        b.send_bin(payload)
        assert a.recv() == (0x2, payload)
    a.close()
    b.close()


@test
def ws_fragmented_message(srv):
    a, b, _ = pair(srv.port)
    a.send_raw(WS.frame(0x2, b"1abc", fin=False) + WS.frame(0x0, b"def", fin=False))
    a.send_raw(WS.frame(0x9, b"ping!"))  # control frame interleaved in a fragmented message
    a.send_raw(WS.frame(0x0, b"ghi", fin=True))
    fin, op, payload = a.recv_frame()
    assert (op, payload) == (0xA, b"ping!")
    assert b.recv() == (0x2, b"abcdefghi")
    a.close()
    b.close()


@test
def ws_app_ping_and_build_id(srv):
    """Pages check their connection with a text ping the server answers itself."""
    a, b, _ = pair(srv.port)
    a.send_server('{"type":"ping"}')
    assert a.recv_json() == {"type": "pong"}
    a.send_server('{"type":"hello"}')  # anything else without an address goes nowhere
    a.send_text('{"type":"ping"}')  # with an address, it's for the other device
    assert b.recv() == (0x1, b'{"type":"ping"}')
    a.close()
    b.close()
    c = WS(srv.port)
    hello = c.recv_json()
    c.close()
    assert re.fullmatch(r"[0-9a-f]{16}", hello["build"]), hello
    page = get(srv.port, "/")[2]
    assert f"const BUILD = '{hello['build']}'".encode() in page


@test
def ws_ping_pong(srv):
    a = WS(srv.port)
    a.recv_json()
    a.send_raw(WS.frame(0x9, b"hi"))
    assert a.recv_frame()[1:] == (0xA, b"hi")
    a.close()


@test
def ws_session_full_and_missing(srv):
    a, b, code = pair(srv.port)
    c = WS(srv.port, "/ws?s=" + code)
    err = c.recv_json()
    assert err["type"] == "error" and err["code"] == "full", err
    assert c.expect_closed() == 4009
    d = WS(srv.port, "/ws?s=ZZZZZZ")
    err = d.recv_json()
    assert err["type"] == "error" and err["code"] == "not_found", err
    assert d.expect_closed() == 4004
    a.close()
    b.close()


@test
def ws_peer_leave_and_rejoin(srv):
    a, b, code = pair(srv.port)
    a.close()
    b.expect_peer(False)
    # session survives while one device remains; a new device can join it
    c = WS(srv.port, "/ws?s=" + code)
    assert c.recv_json()["session"] == code
    c.expect_peer(True)
    b.expect_peer(True)
    c.send_text("hello again")
    assert b.recv() == (0x1, b"hello again")
    # abrupt disconnect (no close frame) is noticed too
    c.sock.close()
    b.expect_peer(False)
    b.close()
    # last device gone -> the session waits a while for devices to come back...
    time.sleep(0.3)
    d = WS(srv.port, "/ws?s=" + code)
    assert d.recv_json()["session"] == code
    d.close()
    # ...and is destroyed once the timeout has passed with nobody in it
    time.sleep(SESSION_TIMEOUT + 1.5)
    e = WS(srv.port, "/ws?s=" + code)
    assert e.recv_json()["code"] == "not_found"
    e.sock.close()


@test
def ws_peer_ids_and_reconnect_takeover(srv):
    a = join(srv.port, client_id="device-A")
    code = a.code
    b = join(srv.port, code, "device_B")
    assert a.hello["id"] == public_id(code, "device-A") and b.hello["id"] == public_id(code, "device_B")
    a.expect_peer(True, "device_B")
    b.expect_peer(True, "device-A")
    # B's network dies silently; the server still thinks the old connection is alive.
    # A different device is refused (also one that uses B's public id, which A knows),
    # but B coming back takes over its own slot.
    for other in ("someone-else", b.hello["id"]):
        c = join(srv.port, code, other)
        assert c.hello["code"] == "full"
        c.sock.close()
    b2 = join(srv.port, code, "device_B")
    assert b2.hello["session"] == code and b2.hello["slot"] == b.hello["slot"]
    b2.expect_peer(True, "device-A")
    a.expect_peer(False, "device_B")
    a.expect_peer(True, "device_B")
    assert b.expect_closed() == 4001  # the stale connection is closed
    a.send_text("resumed")
    assert b2.recv() == (0x1, b"resumed")
    # invalid ids are ignored (treated as no id)
    a.close()
    b2.expect_peer(False)
    d = WS(srv.port, f"/ws?s={code}&c=bad%22id")
    d.recv_json()
    b2.expect_peer(True)
    for x in (b2, d):
        x.close()


@test
def ws_both_drop_and_return(srv):
    """Both devices lose their connection; the session waits for them."""
    a = WS(srv.port, "/ws?c=one")
    code = a.recv_json()["session"]
    b = WS(srv.port, f"/ws?s={code}&c=two")
    b.recv_json(), a.recv_json(), b.recv_json()
    a.sock.close()
    b.sock.close()
    time.sleep(0.3)
    a2 = WS(srv.port, f"/ws?s={code}&c=one")
    assert a2.recv_json()["session"] == code
    b2 = WS(srv.port, f"/ws?s={code}&c=two")
    assert b2.recv_json()["session"] == code
    assert a2.recv_json()["id"] == public_id(code, "two") and b2.recv_json()["id"] == public_id(code, "one")
    a2.close()
    b2.close()


@test
def ws_sessions_isolated(srv):
    pairs = [pair(srv.port) for _ in range(20)]
    codes = {p[2] for p in pairs}
    assert len(codes) == 20
    for i, (a, b, _) in enumerate(pairs):
        a.send_text(f"msg {i}")
    for i, (a, b, _) in enumerate(pairs):
        assert b.recv() == (0x1, f"msg {i}".encode())
    for a, b, _ in pairs:
        a.close()
        b.close()


@test
def ws_message_without_peer_is_dropped(srv):
    a = WS(srv.port)
    a.recv_json()
    a.send_text("nobody here")
    a.send_raw(WS.frame(0x9, b"x"))
    assert a.recv_frame()[1:] == (0xA, b"x")  # still alive
    a.close()


@test
def ws_protocol_errors(srv):
    a, b, _ = pair(srv.port)
    a.send_raw(WS.frame(0x1, b"unmasked", mask=False))
    assert a.expect_closed() == 1002
    b.expect_peer(False)
    b.close()

    a, b, _ = pair(srv.port)
    a.send_raw(WS.frame(0x0, b"orphan continuation"))
    assert a.expect_closed() == 1002
    b.close()

    a, b, _ = pair(srv.port)
    # announce a 5 MB frame (over the 4 MB limit); only the header is needed
    a.send_raw(struct.pack("!BBQ", 0x82, 0x80 | 127, 5 << 20) + b"\0\0\0\0")
    assert a.expect_closed() == 1009
    b.close()


@test
def ws_bulk_transfer_integrity(srv):
    """Stream 64 MB in 256 KB chunks while the receiver reads concurrently."""
    a, b, _ = pair(srv.port)
    total, chunk = 64 << 20, 256 << 10
    sent_hash, recv_hash = hashlib.sha256(), hashlib.sha256()
    received = [0]

    def reader():
        while received[0] < total:
            op, payload = b.recv()
            assert op == 0x2
            recv_hash.update(payload)
            received[0] += len(payload)

    t = threading.Thread(target=reader)
    t.start()
    start = time.time()
    seed = os.urandom(chunk)
    for i in range(total // chunk):
        data = seed[i % 256:] + seed[:i % 256]
        sent_hash.update(data)
        a.send_bin(data)
    t.join(60)
    elapsed = time.time() - start
    assert received[0] == total and sent_hash.digest() == recv_hash.digest()
    print(f"        64 MB relayed in {elapsed:.2f}s ({total / elapsed / 1e6:.0f} MB/s)")
    a.close()
    b.close()


@test
def ws_backpressure_bounds_memory(srv):
    """A slow receiver must not make the server buffer the whole stream."""
    a, b, _ = pair(srv.port)
    b.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64 << 10)
    base = srv.rss_kb()
    total, chunk = 96 << 20, 256 << 10
    data = os.urandom(chunk)
    sent = [0]

    def writer():
        try:
            for _ in range(total // chunk):
                a.send_bin(data)
                sent[0] += chunk
        except OSError:
            pass

    t = threading.Thread(target=writer, daemon=True)
    t.start()
    time.sleep(2.0)  # receiver is not reading at all
    stalled_at = sent[0]
    peak = srv.rss_kb()
    assert stalled_at < total, "sender should have been throttled"
    assert peak - base < 40 * 1024, f"server grew by {(peak - base) / 1024:.0f} MB"
    got = 0
    while got < total:
        op, payload = b.recv()
        assert op == 0x2 and payload == data
        got += len(payload)
    t.join(10)
    print(f"        sender stalled at {stalled_at >> 20} MB, server RSS grew {(peak - base) / 1024:.1f} MB")
    a.close()
    b.close()


@test
def ws_pipelined_frames_after_handshake(srv):
    """Frames sent in the same packet as the handshake are not lost."""
    a = WS(srv.port)
    code = a.recv_json()["session"]
    s = connect(srv.port)
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall((f"GET /ws?s={code} HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode()
              + WS.frame(0x1, b"0early bird"))
    a.expect_peer(True)
    assert a.recv() == (0x1, b"early bird")
    s.close()
    a.close()


# ---------------------------------------------------------------- group sessions

def group(port, n):
    """An open group of n devices, d0 (the owner) to d<n-1>, which all know each other."""
    devs = [join(port, client_id="d0")]
    devs[0].options(group=True)
    assert devs[0].recv_json() == {"type": "options", "group": "open", "e2e": False}
    for i in range(1, n):
        new = join(port, devs[0].code, f"d{i}")
        assert new.hello["group"] == "open" and not new.hello["owner"], new.hello
        for j, old in enumerate(devs):
            assert new.expect_peer(True, f"d{j}")["slot"] == old.hello["slot"]
            assert old.expect_peer(True, f"d{i}")["slot"] == new.hello["slot"]
        devs.append(new)
    return devs


@test
def ws_group_everyone_talks_to_everyone(srv):
    devs = group(srv.port, 10)
    assert len({d.hello["slot"] for d in devs}) == 10
    full = join(srv.port, devs[0].code)
    assert full.hello["code"] == "full" and full.expect_closed() == 4009
    # every device to every other, text and binary: only the addressee gets it, marked with the sender
    for a in devs:
        for b in devs:
            if a is not b:
                a.to = b.hello["slot"]
                a.send_text(f"{a.hello['slot']}>{b.hello['slot']}")
                a.send_bin(b"\0\xff" + bytes([a.to]))
    for b in devs:
        got = {(op, b.sender, p) for op, p in (b.recv() for _ in range(18))}
        me = b.hello["slot"]
        assert got == {(1, s, f"{s}>{me}".encode()) for s in range(10) if s != me} | \
            {(2, s, b"\0\xff" + bytes([me])) for s in range(10) if s != me}, got
    # to itself, to nobody, without an address: dropped, and the connection lives on
    for to in (devs[0].hello["slot"], ":", "x", "/"):
        devs[0].to = to
        devs[0].send_text("?")
    devs[0].send_raw(WS.frame(0x1, b""))
    devs[0].send_server('{"type":"ping"}')
    assert devs[0].recv_json() == {"type": "pong"}
    # one leaves: all others hear it, and there's room again
    devs[4].close()
    for d in devs[:4] + devs[5:]:
        d.expect_peer(False, "d4")
    again = join(srv.port, devs[0].code, "d4")
    assert again.hello["slot"] == devs[4].hello["slot"], "a returning device gets its slot back"
    for d in devs + [again]:
        d.sock.close()


@test
def ws_group_closing(srv):
    """Only the owner opens and closes the group; closed, it only takes back its own devices."""
    a, b, c = group(srv.port, 3)
    code = a.code
    b.options(group=False)  # not the owner: ignored
    b.send_server('{"type":"ping"}')
    assert b.recv_json() == {"type": "pong"}
    a.options(group=False)
    for d in (a, b, c):
        assert d.recv_json() == {"type": "options", "group": "closed", "e2e": False}
    c.close()
    a.expect_peer(False), b.expect_peer(False)
    x = join(srv.port, code, "stranger")
    assert x.hello["code"] == "closed" and x.expect_closed() == 4009
    c = join(srv.port, code, "d2")
    assert c.hello["group"] == "closed"
    a.expect_peer(True, "d2"), b.expect_peer(True, "d2")
    # the owner is still the owner after reconnecting
    a.close()
    a = join(srv.port, code, "d0")
    assert a.hello["owner"]
    a.options(group=True, e2e=True)
    a.expect_peer(True), a.expect_peer(True)
    assert a.recv_json() == {"type": "options", "group": "open", "e2e": True}
    x = join(srv.port, code, "stranger")
    assert x.hello["group"] == "open" and x.hello["e2e"], x.hello
    for d in (a, b, c, x):
        d.close()
    # with two devices, closing makes it an ordinary session for two again
    a, b = group(srv.port, 2)
    a.options()
    assert a.recv_json()["group"] == "pair"
    x = join(srv.port, a.code)
    assert x.hello["code"] == "full"
    for d in (a, b, x):
        d.close()


@test
def ws_group_shrinks_to_a_pair(srv):
    """A closed group becomes an ordinary session once at most two devices are left."""
    def closed(n):
        devs = group(srv.port, n)
        devs[0].options(group=False)
        for d in devs:
            assert d.recv_json()["group"] == "closed"
        return devs

    def is_pair(d):
        assert d.recv_json() == {"type": "options", "group": "pair", "e2e": False}

    # leaving on purpose (4000) counts at once, but only when it brings the group down to two
    a, b, c, d = closed(4)
    d.close(4000)
    for x in (a, b, c):
        x.expect_peer(False, "d3")
    c.close(4000)
    for x in (a, b):
        x.expect_peer(False, "d2")
        is_pair(x)
    assert join(srv.port, a.code).hello["code"] == "full"
    # and like in any session for two, someone else may take a free place
    b.close(4000)
    a.expect_peer(False)
    e = join(srv.port, a.code, "new")
    assert e.hello["group"] == "pair"
    a.close(), e.close()

    # a lost connection isn't leaving: the device gets the session timeout to return
    a, b, c = closed(3)
    c.sock.close()
    a.expect_peer(False), b.expect_peer(False)
    c = join(srv.port, a.code, "d2")
    assert c.hello["group"] == "closed", c.hello
    a.expect_peer(True), b.expect_peer(True)
    t0 = time.time()
    c.sock.close()
    for x in (a, b):
        x.expect_peer(False)
        is_pair(x)
    assert time.time() - t0 > SESSION_TIMEOUT - 1.1, time.time() - t0
    a.close(), b.close()

    # members are never locked out: one that returns later makes it a group again
    a, b, c = closed(3)
    c.close(4000)
    for x in (a, b):
        x.expect_peer(False)
        is_pair(x)
    assert join(srv.port, a.code, "stranger").hello["code"] == "full"
    c = join(srv.port, a.code, "d2")
    assert c.hello["group"] == "closed", c.hello
    for x in (a, b):  # told before the third device appears
        assert x.recv_json()["group"] == "closed"
        x.expect_peer(True, "d2")
    for x in (a, b, c):
        x.close()

    # an open group stays open, however few are left
    a, b, c = group(srv.port, 3)
    b.close(4000), c.close(4000)
    a.expect_peer(False), a.expect_peer(False)
    a.send_server('{"type":"ping"}')
    assert a.recv_json() == {"type": "pong"}
    a.close()


@test
def ws_group_slots_are_recycled(srv):
    """Many devices may come and go; a slot is reused as late as possible."""
    a, b = group(srv.port, 2)
    slots = []
    for i in range(20):
        x = join(srv.port, a.code, f"guest{i}")
        slots.append(x.hello["slot"])
        x.close(4000)
        a.expect_peer(True), a.expect_peer(False)
    own = {a.hello["slot"], b.hello["slot"]}
    assert not own & set(slots) and all(len(set(slots[i:i + 8])) == 8 for i in range(12)), slots
    a.close()
    b.close()


@test
def ws_group_slow_device_does_not_stall_others(srv):
    """One device stops reading while the owner sends to all: the others still get everything."""
    a, b, c = group(srv.port, 3)
    data = os.urandom(1 << 20)
    for i in range(60):
        if i < 16:  # what pages keep in flight at most, from several senders
            a.to = c.hello["slot"]
            a.send_bin(data)
        a.to = b.hello["slot"]
        a.send_bin(data)
        b_got = b.recv()
        while b_got[0] == 1:
            b_got = b.recv()
        assert b_got == (2, data)
    for _ in range(16):  # and nothing was lost for the slow one
        got = c.recv()
        while got[0] == 1:
            got = c.recv()
        assert got == (2, data)
    for d in (a, b, c):
        d.close()


# ---------------------------------------------------------------- TLS only

@test
def tls_plain_http_is_redirected(srv):
    st, h, body = http(srv.port, b"GET /some/path?s=ABC HTTP/1.1\r\nHost: my-pc.lan:8443\r\n\r\n", tls=False)
    assert st == 301 and h["location"] == "https://my-pc.lan:8443/some/path?s=ABC", (st, h)


@test
def tls_handshake_details(srv):
    s = connect(srv.port)
    assert s.version() in ("TLSv1.2", "TLSv1.3"), s.version()
    s.close()
    # a client that doesn't trust the certificate fails, and the server carries on
    raw = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
    try:
        ssl.create_default_context().wrap_socket(raw, server_hostname="127.0.0.1")
        raise AssertionError("untrusted certificate was accepted")
    except ssl.SSLCertVerificationError:
        pass
    assert get(srv.port, "/health")[2] == b"ok\n"


@test
def tls_garbage_and_abandoned_handshakes(srv):
    bad = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
    bad.sendall(b"\x16\x03\x01\x00\x05hello-not-a-client-hello")
    # the server may send a TLS alert first, but must close the connection
    while True:
        try:
            if not bad.recv(4096):
                break
        except ConnectionResetError:
            break
    stalled = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
    stalled.sendall(b"\x16")  # starts a handshake and never finishes it
    # neither blocks the server
    a, b, _ = pair(srv.port)
    a.send_text("still serving")
    assert b.recv() == (0x1, b"still serving")
    for x in (bad, stalled, a, b):
        x.close()


# ---------------------------------------------------------------- options

def test_options():
    srv = Server("--url", "https://files.example.com/")
    try:
        a = WS(srv.port)
        h = a.recv_json()
        assert h["url"] == f"https://files.example.com/?s={h['session']}", h
        a.close()
    finally:
        srv.stop()
    srv = Server("--url", "https://example.com/tools/plopp/")  # under a path, behind a proxy
    try:
        a = WS(srv.port)
        h = a.recv_json()
        assert h["url"] == f"https://example.com/tools/plopp/?s={h['session']}", h
        a.close()
    finally:
        srv.stop()
    PASSED.append("option_url")
    print("  ok  option_url")

    with tempfile.NamedTemporaryFile("w", suffix=".html", delete=False) as f:
        f.write("<p>custom template {{VERSION}} / {{VERSION}}</p>")
    srv = Server("--web", f.name)
    try:
        st, _, body = get(srv.port, "/")
        assert st == 200 and body == b"<p>custom template 2.0.0 / 2.0.0</p>", body
    finally:
        srv.stop()
        os.unlink(f.name)
    PASSED.append("option_web_template")
    print("  ok  option_web_template")

    r = subprocess.run([BIN, "--web", "/nonexistent.html", "-q"], capture_output=True)
    assert r.returncode != 0
    r = subprocess.run([BIN, "--port", "99999"], capture_output=True)
    assert r.returncode == 2
    r = subprocess.run([BIN, "--help"], capture_output=True)
    assert r.returncode == 0 and b"Usage" in r.stderr
    r = subprocess.run([BIN, "--session-timeout", "-1"], capture_output=True)
    assert r.returncode == 2
    for n in ("1", "65", "x"):
        r = subprocess.run([BIN, "--max-devices", n], capture_output=True)
        assert r.returncode == 2 and b"invalid number of devices" in r.stderr
    r = subprocess.run([BIN, "--key", KEY], capture_output=True)
    assert r.returncode == 2 and b"--key requires --cert" in r.stderr
    r = subprocess.run([BIN, "--cipher", "chacha"], capture_output=True)
    assert r.returncode == 2 and b"--cipher requires --cert" in r.stderr
    r = subprocess.run([BIN, "--cipher", "rot13"], capture_output=True)
    assert r.returncode == 2 and b"invalid cipher" in r.stderr
    r = subprocess.run([BIN, "--cert", "/nonexistent.pem", "-q"], capture_output=True)
    assert r.returncode == 1 and r.stderr, r.stderr
    PASSED.append("option_validation")
    print("  ok  option_validation")

    # startup banner: the addresses to open
    port = free_port()
    p = subprocess.Popen([BIN, "-p", str(port), *cert_args()], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    time.sleep(0.5)
    p.terminate()
    out, _ = p.communicate(timeout=5)
    assert p.returncode == 0
    assert f"Open on this computer:  {SCHEME}://localhost:{port}/".encode() in out, out
    assert re.search(rb"Open on other devices:  https?://\S+:%d/" % port, out), out
    PASSED.append("startup_banner")
    print("  ok  startup_banner")

    test_max_devices()
    test_redirect_page()
    if TLS:
        test_tls_options()


def test_max_devices():
    # the most there can be: every slot reachable, one more is refused
    srv = Server("--max-devices", "64")
    try:
        devs = group(srv.port, 64)
        assert devs[0].hello["max"] == 64 and {d.hello["slot"] for d in devs} == set(range(64))
        assert join(srv.port, devs[0].code).hello["code"] == "full"
        for a, b in ((devs[0], devs[63]), (devs[63], devs[0]), (devs[40], devs[11])):
            a.to = b.hello["slot"]
            a.send_text("hi")
            assert b.recv() == (1, b"hi") and b.sender == a.hello["slot"]
        for d in devs:
            d.sock.close()
    finally:
        srv.stop()
    srv = Server("-m", "3")
    try:
        a, b, c = group(srv.port, 3)
        assert join(srv.port, a.code).hello["code"] == "full"
        # the place of a device that lost its connection is kept...
        c.sock.close()
        a.expect_peer(False)
        assert join(srv.port, a.code, "newcomer").hello["code"] == "full"
        c = join(srv.port, a.code, "d2")
        assert c.hello["group"] == "open"
        # ...but not that of one that left
        a.expect_peer(True)
        c.close(4000)
        a.expect_peer(False)
        assert join(srv.port, a.code, "newcomer").hello["group"] == "open"
    finally:
        srv.stop()
    # 2: no groups, whatever the page asks for
    srv = Server("--max-devices", "2")
    try:
        a = join(srv.port, client_id="a")
        a.options(group=True)
        assert a.hello["max"] == 2 and a.recv_json()["group"] == "pair"
        b = join(srv.port, a.code)
        assert join(srv.port, a.code).hello["code"] == "full" and b.hello["group"] == "pair"
    finally:
        srv.stop()
    PASSED.append("option_max_devices")
    print("  ok  option_max_devices")


def test_redirect_page():
    root = tempfile.mkdtemp(prefix="plopp-webroot-")
    page = os.path.join(root, "index.html")

    def read():
        with open(page) as f:
            return f.read()

    def refused(path, reason):
        r = subprocess.run([BIN, "-q", "-p", str(free_port()), "-r", path], capture_output=True, timeout=5)
        assert r.returncode == 1 and reason in r.stderr, (path, r)

    def start(*args):
        srv = Server("--redirect-page", page, *args)
        deadline = time.time() + 5
        while time.time() < deadline and not (os.path.exists(page) and f":{srv.port}/" in read()):
            time.sleep(0.02)
        return srv

    try:
        # written while running (readable whatever the umask), removed by every normal way to stop
        old = os.umask(0o077)
        try:
            for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
                srv = start()
                assert re.search(rf'href="{SCHEME}://[^/"]+:{srv.port}/"', read()), read()
                assert "location.hostname" in read() and os.stat(page).st_mode & 0o777 == 0o644
                srv.proc.send_signal(sig)
                assert srv.proc.wait(5) == 0 and not os.path.exists(page), sig
        finally:
            os.umask(old)

        # left behind by a crash: replaced by the next start
        srv = start()
        srv.proc.kill()
        srv.proc.wait(5)
        assert os.path.exists(page)
        srv = start()
        assert f":{srv.port}/" in read()

        # a second server that can't open its port leaves the running one's page alone
        before = read()
        r = subprocess.run([BIN, "-q", "-p", str(srv.port), "-r", page], capture_output=True, timeout=5)
        assert r.returncode == 1 and read() == before, r

        # changed by someone while running: theirs now
        with open(page, "w") as f:
            f.write("mine")
        srv.stop()
        assert read() == "mine"

        # never overwrites other files, links or folders
        refused(page, b"not overwriting")
        assert read() == "mine"
        open(page, "w").close()
        refused(page, b"not overwriting")
        os.unlink(page)
        os.symlink("elsewhere", page)
        refused(page, b"cannot replace")
        assert os.path.islink(page) and not os.path.exists(os.path.join(root, "elsewhere"))
        os.unlink(page)
        refused(root, b"cannot replace")
        refused(os.path.join(root, "missing", "index.html"), b"cannot create")

        # with --url: straight there, without a script, and escaped
        srv = Server("-r", page, "--url", 'https://x.example:9/a?b&"<c>')
        time.sleep(0.2)
        html = read()
        srv.stop()
        assert 'content="0; url=https://x.example:9/a?b&#38;&#34;&#60;c&#62;/"' in html, html
        assert "<script" not in html and not os.path.exists(page), html
    finally:
        shutil.rmtree(root)
    PASSED.append("redirect_page")
    print("  ok  redirect_page")


def test_tls_options():
    # certificate and key in one PEM file, passed with --cert only
    combined = os.path.join(CERT_DIR, "combined.pem")
    with open(combined, "w") as f:
        f.write(open(CERT).read() + open(KEY).read())
    port = free_port()
    p = subprocess.Popen([BIN, "-p", str(port), "-q", "--cert", combined])
    try:
        time.sleep(0.3)
        assert get(port, "/health")[2] == b"ok\n"
    finally:
        p.terminate()
        p.wait(5)
    PASSED.append("tls_combined_pem")
    print("  ok  tls_combined_pem")

    # a key that doesn't belong to the certificate is refused at startup
    other_cert, other_key = os.path.join(CERT_DIR, "o.pem"), os.path.join(CERT_DIR, "ok.pem")
    make_cert(other_cert, other_key, "other")
    r = subprocess.run([BIN, "-q", "--cert", CERT, "--key", other_key], capture_output=True)
    assert r.returncode == 1 and b"does not match" in r.stderr, r.stderr
    r = subprocess.run([BIN, "-q", "--cert", KEY, "--key", KEY], capture_output=True)  # not a certificate
    assert r.returncode == 1 and b"cannot load certificate" in r.stderr, r.stderr
    PASSED.append("tls_bad_pem_files")
    print("  ok  tls_bad_pem_files")

    # the preferred cipher. OpenSSL can be told to ignore the AES instructions of
    # x86 processors; the default is then ChaCha20.
    no_aes = {"OPENSSL_ia32cap": "~0x200000200000000:~0x60000000000"}
    cases = [(["--cipher", "aes"], no_aes, "AES"), (["--cipher", "chacha"], {}, "CHACHA20")]
    if platform.machine().lower() in ("x86_64", "amd64"):
        cases += [([], no_aes, "CHACHA20"), (["--cipher", "auto"], no_aes, "CHACHA20")]
    for args, env, expected in cases:
        port = free_port()
        p = subprocess.Popen([BIN, "-p", str(port), *cert_args(), *args], env=dict(os.environ, **env), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            time.sleep(0.5)
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                ctx = ssl.create_default_context(cafile=CERT)
                ctx.maximum_version = version
                with ctx.wrap_socket(socket.create_connection(("127.0.0.1", port)), server_hostname="127.0.0.1") as s:
                    assert expected in s.cipher()[0], (args, s.cipher())
            # only a preference: a client that doesn't know the cipher can still connect
            ctx = ssl.create_default_context(cafile=CERT)
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            other = "ECDHE+AESGCM" if expected == "CHACHA20" else "ECDHE+CHACHA20"
            ctx.set_ciphers(other)
            with ctx.wrap_socket(socket.create_connection(("127.0.0.1", port)), server_hostname="127.0.0.1") as s:
                assert expected not in s.cipher()[0], (args, s.cipher())
        finally:
            p.terminate()
            out, _ = p.communicate(timeout=5)
        assert expected in re.search(rb"Preferred cipher: +(\S+)", out)[1].decode().upper(), out
    PASSED.append("tls_preferred_cipher")
    print("  ok  tls_preferred_cipher")


def main():
    make_cert(CERT, KEY)
    print(f"mode: {'HTTPS/WSS' if TLS else 'plain HTTP/WS'}")
    srv = Server("--session-timeout", str(SESSION_TIMEOUT))
    prefixes = ("http_", "ws_", "tls_") if TLS else ("http_", "ws_")
    try:
        for name, fn in list(globals().items()):
            if name.startswith(prefixes) and callable(fn):
                fn(srv)
        assert srv.proc.poll() is None, "server crashed"
        assert srv.stop() == 0, "server did not exit cleanly on SIGTERM"
    except Exception:
        srv.proc.kill()
        raise
    test_options()
    shutil.rmtree(CERT_DIR, ignore_errors=True)
    print(f"integration tests ({'TLS' if TLS else 'plain'}): {len(PASSED)} passed")


if __name__ == "__main__":
    main()
