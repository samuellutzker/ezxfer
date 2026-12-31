# Plopp

Send files between a computer and a phone, or any two devices, right from the browser. Open the page, scan the QR code, pick files. No app, no account, no cloud.

| Desktop | Phone | A group, in dark mode |
|---|---|---|
| ![desktop](docs/desktop.png) | ![phone](docs/phone.png) | ![dark](docs/desktop-dark.png) |

## Features

- **Pair by QR code** or by typing a 6-character session code.
- **Both directions:** each device can send. Files show up on the other side with Accept / Decline.
- **Groups:** optionally up to 10 devices in one session (or more, see `--max-devices`), each sending to everyone or to chosen devices.
- **A small "plopp"** tells you a file has arrived. The speaker button turns it off.
- **Large files:** data streams straight through and is never stored on the server.
- **Checked:** every file is checksummed on both sides and read back where possible; damage shows as an error, never as a received file.
- **Robust on phones:** transfers resume after a dropped connection, and with HTTPS the screen stays on while transferring.
- **Optional HTTPS** with your own certificate, and with it optional **end-to-end encryption**: the server only relays data it can't read.
- **A single small C program:** the web app is built in. It needs no dependencies, or only OpenSSL if you want HTTPS.
- Responsive, with light and dark themes.

## Build & run

```sh
make
./plopp
```

Open `http://localhost:8080` on the computer and scan the QR code with your phone. The server also prints the address for other devices.

It builds with gcc or clang on Linux and macOS. `make` uses OpenSSL if it's installed; `make TLS=0` builds without it.

```
Options:
  -p, --port PORT    TCP port to listen on (default 8080)
  -b, --bind ADDR    IPv4 address to bind (default 0.0.0.0)
  -u, --url URL      public base URL for join links and QR codes
                     (default: http://<lan-ip>:<port>)
  -w, --web FILE     serve FILE as the page template instead of the
                     built-in one ({{VERSION}} and {{BUILD}} are
                     substituted)
  -c, --cert FILE    serve HTTPS using this PEM certificate (chain);
                     without it the server speaks plain HTTP
  -k, --key FILE     PEM private key for --cert (default: read the
                     key from the --cert file)
  -r, --redirect-page FILE
                     while running, keep an HTML page at FILE that sends
                     visitors here (for the web root of another server)
  -m, --max-devices N
                     how many devices a group session may have, 2 to 64
                     (default 10; 2 turns group sessions off)
  -t, --session-timeout SECONDS
                     how long a session waits for its devices to
                     reconnect after both dropped (default 120)
  -q, --quiet        no banner or logging
  -h, --help         show this help
```

## HTTPS

```sh
./plopp --cert cert.pem --key key.pem
```

HTTPS encrypts transfers and lets phones stream large downloads to disk and keep the screen on. Plain `http://` requests to the same port are redirected.

Phones need to **trust** the certificate. Otherwise some browsers refuse the connection or the streamed downloads. The easiest way is [mkcert](https://github.com/FiloSottile/mkcert): install its root certificate on the phone once, then create a certificate for your computer's LAN address:

```sh
mkcert -cert-file cert.pem -key-file key.pem 192.168.1.20 localhost
```

## With an existing web server

If the machine already runs a web server, let it forward a path such as `/plopp/` to Plopp. The site's own HTTPS then covers Plopp too, and no extra port needs to be open:

```sh
./plopp --bind 127.0.0.1 --url https://your.host/plopp
```

`--url` is the address other devices use; the web server must strip the path when forwarding, as these do:

**nginx**, in the `server` block:

```nginx
location /plopp/ {
    proxy_pass http://127.0.0.1:8080/;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
}
```

**Caddy**, in the site block:

```
redir /plopp /plopp/
handle_path /plopp/* {
    reverse_proxy 127.0.0.1:8080
}
```

**Apache** 2.4.47 or newer, with `mod_proxy` and `mod_proxy_http`:

```apache
RedirectMatch ^/plopp$ /plopp/
ProxyPass "/plopp/" "http://127.0.0.1:8080/" upgrade=websocket
```

A subdomain of its own works the same way, with `/` in place of `/plopp/`. Prefer one if the site also hosts pages you don't trust: pages on the same host name can access each other's data in the browser, including end-to-end encryption keys.

**If you can't change the web server's configuration** but can write to its web root, Plopp can put a redirect page there instead:

```sh
./plopp --redirect-page /var/www/html/plopp/index.html
```

Opening `http://your.host/plopp/` then leads to Plopp's own port on the same host name (or to `--url`, if given). The folder must exist. Plopp deletes the page when it stops; one left behind by a crash is replaced at the next start. It never overwrites any other file.

With a redirect, browsers connect to Plopp directly, so its port must be reachable and HTTPS needs `--cert`. If the site uses HTTPS with HSTS, `--cert` is required: browsers then insist on HTTPS for every port of that host name.

## End-to-end encryption

On HTTPS pages, tick **End-to-end encryption** before the other device connects. Files and file names are then encrypted in the browser (AES-256-GCM) with a key the server never sees.
- **Scanning the QR code or opening the link** joins with the key; it's part of the link.
- **Typing the session code** asks for the key shown under the QR code.

The page itself is still served by Plopp, so this protects against the relay and anything in between (e.g. a proxy), not against a modified server. In a group, all devices share the key.

## Group sessions

Tick **Group session** on the device that shows the QR code, and up to 10 devices can join with the same code. The server's `--max-devices` option changes that limit, up to 64, or turns groups off.
- **Everyone can send**, to everyone or to the devices picked above the file area. Give your device a name so the others recognize it; it's used in groups only, and emptying the field brings back the default.
- **Files for everyone stay on offer** while the sender's page is open: whoever joins later gets the offer too, until the sender presses *Stop sharing*.
- **Untick it** to close the group: nobody new can join, but devices that were in it can still come back. Once only two are left, it looks like an ordinary session again, until one of the others returns.

Each receiver gets its own transfer, so nobody waits for a slower device. It also means that a file for 5 devices is uploaded 5 times by the sender.

## Good to know

- Anyone with the session code can join while there's room: two devices, or 10 (`--max-devices`) in a group session.
- Without HTTPS, a received file is held in memory until it's complete. That's fine for photos and videos, but files of several GB may exceed what a phone or tablet allows; the page warns before you accept one. With HTTPS, current browsers save it to disk as it arrives.
- Reloading the page cancels its running transfers.

## Development

```sh
make test   # unit, QR, integration and browser tests
```

The tests need a few test-only tools: the `openssl` command, `pip install qrcode`, and Playwright with its Chromium: `cd tests && npm install && npx playwright install chromium`. Suites whose tools are missing are skipped. The [developer guide](docs/DEVELOPMENT.md) explains the architecture, the protocol and the test suites.
