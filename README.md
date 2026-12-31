# Plopp

Send files between a computer and a phone, or any two devices, right from the browser. Open the page, scan the QR code, pick files. No app, no account, no cloud.

| Desktop | Phone | Group |
|---|---|---|
| ![desktop](docs/desktop.png) | ![phone](docs/phone.png) | ![group](docs/group.png) |

- **Pair** by QR code or a 6-character session code; both devices can send.
- **Groups:** more than two devices in one session.
- **Large files** stream straight through and are never stored on the server.
- **Reliable:** transfers resume after a dropped connection, and every file is checksummed.
- **Private:** optional HTTPS and end-to-end encryption.
- **One small C program** with the web app built in. OpenSSL is needed only for HTTPS.

## Build & run

Builds with gcc or clang on Linux and macOS:

```sh
git clone https://github.com/samuellutzker/plopp && cd plopp
make        # or make TLS=0 to build without OpenSSL
./plopp
```

Open `http://localhost:8080` on the computer and scan the QR code with your phone. `./plopp --help` lists all options, such as `--port`.

## HTTPS

```sh
./plopp --cert cert.pem --key key.pem
```

Besides encrypting the connection, HTTPS lets phones save large downloads to disk as they arrive and keep the screen on.

Your devices need to **trust** the certificate. The easiest way is [mkcert](https://github.com/FiloSottile/mkcert): install its root certificate on the phone once, then create a certificate for your computer's LAN address:

```sh
mkcert -cert-file cert.pem -key-file key.pem 192.168.1.20 localhost
```

If the machine already runs a web server, Plopp can [run behind it](docs/WEBSERVER.md) and use its HTTPS.

## Install as an app

Over HTTPS, choose **Install** or **Add to Home Screen** in the browser's menu. Plopp then gets its own icon and window. The server still has to be running.

## End-to-end encryption

On HTTPS pages, tick **End-to-end encryption** before the other device connects. Files and file names are then encrypted in the browser with a key the server never sees. The QR code and link contain the key; when joining by session code, you type it in.

The page itself still comes from the server, so this protects against anything that relays the data, not against a modified server.

## Group sessions

Tick **Group session** to let up to 10 devices join with the same code (`--max-devices` changes the limit). Everyone can send, to everyone or to chosen devices. Files for everyone are also offered to devices that join later. Untick it to stop new devices from joining.

Each receiver gets its own transfer, so a file for 5 devices is uploaded 5 times.

## Good to know

- Anyone with the session code can join while there's room.
- Without HTTPS, a received file is held in memory until it's complete, so files of several GB may be too much for a phone or tablet.
- Reloading the page cancels its running transfers.

## Development

See the [developer guide](docs/DEVELOPMENT.md) for the architecture, the protocol and the tests.
