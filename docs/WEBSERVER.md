# Plopp behind an existing web server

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

## Without changing its configuration

If you can only write to the web root, Plopp can put a redirect page there instead:

```sh
./plopp --redirect-page /var/www/html/plopp/index.html
```

Opening `http://your.host/plopp/` then leads to Plopp's own port on the same host name (or to `--url`, if given). The folder must exist. Plopp deletes the page when it stops; one left behind by a crash is replaced at the next start. It never overwrites any other file.

With a redirect, browsers connect to Plopp directly, so its port must be reachable and HTTPS needs `--cert`. If the site uses HTTPS with HSTS, `--cert` is required: browsers then insist on HTTPS for every port of that host name.
