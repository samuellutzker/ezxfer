#ifndef EZX_SERVER_H
#define EZX_SERVER_H

/* Slots are addressed by one character from '0' on; '{' marks server messages. */
#define MAX_DEVICES 64

typedef struct {
    const char *bind_addr; /* e.g. "0.0.0.0" */
    int port;
    const char *base_url;  /* optional public URL override, e.g. "http://pc.lan:8080" */
    const char *web_file;  /* optional: serve this HTML template instead of the built-in */
    const char *tls_cert;  /* PEM certificate chain; enables HTTPS when set */
    const char *tls_key;   /* PEM private key (defaults to tls_cert) */
    const char *redirect_page; /* optional: write an HTML page here that leads to us */
    int max_devices;       /* in a group session, up to MAX_DEVICES; 2 turns groups off */
    int session_timeout;   /* seconds an empty session waits for its devices to return */
    int quiet;
} server_config;

/* Runs the event loop. Returns non-zero on startup failure. */
int server_run(const server_config *cfg);

#endif
