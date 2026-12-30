#define _GNU_SOURCE
#include "server.h"
#include "proto.h"
#include "redirect.h"
#include "sha1.h"
#include "tls.h"
#include "index_html.h"
#include "check_js.h"
#include "e2e_js.h"
#include "qr_js.h"
#include "sw_js.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0 /* SIGPIPE is ignored globally */
#endif

#define EZX_VERSION "1.3.0"

#define MAX_CONNS 512
#define MAX_SESSIONS 256
#define HTTP_MAX_HEAD 16384
#define WS_MAX_MSG ((size_t)4 << 20)       /* largest relayed message */
#define FIRST_SLOT '0' /* slot n is addressed as the character '0' + n, see relay() */
/* Stop reading from a session's devices while one has more than this unsent.
 * In a group that would make a slow device hold up all others, so the limit is
 * only a safety net there: the pages keep at most 4 MB per sender in flight. */
#define OUT_HIGH_WATER ((size_t)4 << 20)
#define OUT_HIGH_WATER_GROUP ((size_t)g_cfg->max_devices * ((size_t)4 << 20))
#define READ_CHUNK 65536
#define HTTP_TIMEOUT 15
#define WS_PING_INTERVAL 20
#define WS_TIMEOUT 60
#define CODE_LEN 6
#define CLOSE_GOING_AWAY 1001 /* sent by browsers when a tab is closed or reloaded */
#define CLOSE_LEFT 4000       /* sent by the page: the user pressed Disconnect */
#define RELOAD_TIME 15        /* seconds a closed page has to come back, if it was a reload */
#define APP_PING "{\"type\":\"ping\"}"
#define APP_OPTIONS "{\"type\":\"options\","

static const char CODE_ALPHABET[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

typedef struct {
    uint8_t *d;
    size_t len, cap, off; /* off: consumed prefix (output buffers only) */
} buffer;

struct session;

/* TLS connection states (plain-HTTP servers use TS_PLAIN throughout) */
enum { TS_PLAIN, TS_DETECT, TS_HANDSHAKE, TS_READY };

typedef struct conn {
    int fd;
    int tls_state;
    int tls_want;       /* poll events the TLS handshake is waiting for */
    int redirect_https; /* plain HTTP on a TLS port: answer with a redirect */
    tls_conn *tls;
    int is_ws;
    unsigned close_code; /* from the client's close frame, if it sent one */
    int closing; /* close once the output buffer has been flushed */
    buffer in, out, frag;
    int frag_op;
    struct session *sess;
    time_t last_rx, last_ping, created;
    char addr[64];
    int slot;     /* our place in the session */
    char id[25];  /* what the other devices know us by, see public_id() */
} conn;

/* Who may join. A closed group only takes back devices that were in it. */
enum { PAIR, GROUP_OPEN, GROUP_CLOSED };
static const char *const GROUP_NAMES[] = {"pair", "open", "closed"};

typedef struct session {
    char code[CODE_LEN + 1];
    int group;      /* PAIR, ... */
    int e2e;        /* the devices need a key (only a hint: they check it themselves) */
    char owner[25]; /* id of the device that opened the session and sets the above */
    struct {
        conn *c;     /* NULL while the device is away */
        char id[25]; /* kept, so a device that returns gets its slot back */
        int member;      /* was here while this was a group: may always return */
        time_t expected; /* once gone: until then it may well come back */
    } dev[MAX_DEVICES]; /* the first cfg->max_devices are used */
    int last_slot;      /* most recently assigned */
    time_t empty_since; /* all devices gone: kept for cfg->session_timeout seconds */
} session;

static const server_config *g_cfg;
static conn *g_conns[MAX_CONNS];
static session *g_sessions[MAX_SESSIONS];
static volatile sig_atomic_t g_stop;
static int g_tls; /* serving HTTPS */

static void logf_(const char *fmt, ...)
{
    if (g_cfg && g_cfg->quiet)
        return;
    char ts[32];
    time_t now = time(NULL);
    strftime(ts, sizeof ts, "%H:%M:%S", localtime(&now));
    fprintf(stderr, "[%s] ", ts);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

/* ---------------- buffers ---------------- */

static int buf_reserve(buffer *b, size_t extra)
{
    if (b->len + extra <= b->cap)
        return 0;
    if (b->off > 0 && b->off >= b->len / 2) { /* compact before growing */
        memmove(b->d, b->d + b->off, b->len - b->off);
        b->len -= b->off;
        b->off = 0;
        if (b->len + extra <= b->cap)
            return 0;
    }
    size_t nc = b->cap ? b->cap : 4096;
    while (nc < b->len + extra)
        nc *= 2;
    uint8_t *nd = realloc(b->d, nc);
    if (!nd)
        return -1;
    b->d = nd;
    b->cap = nc;
    return 0;
}

static int buf_append(buffer *b, const void *data, size_t n)
{
    if (buf_reserve(b, n) < 0)
        return -1;
    memcpy(b->d + b->len, data, n);
    b->len += n;
    return 0;
}

static void buf_free(buffer *b)
{
    free(b->d);
    memset(b, 0, sizeof *b);
}

static size_t out_pending(const conn *c) { return c ? c->out.len - c->out.off : 0; }

/* ---------------- helpers ---------------- */

static void random_bytes(uint8_t *p, size_t n)
{
    static int fd = -2;
    if (fd == -2)
        fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    size_t got = 0;
    while (fd >= 0 && got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r <= 0)
            break;
        got += (size_t)r;
    }
    if (got < n) { /* extremely unlikely fallback */
        static unsigned seed;
        if (!seed)
            seed = (unsigned)time(NULL) ^ (unsigned)getpid();
        for (; got < n; got++)
            p[got] = (uint8_t)(rand_r(&seed) >> 7);
    }
}

/* Best-effort LAN IPv4 address of this machine (falls back to 127.0.0.1). */
static void lan_address(char *out, size_t outsz)
{
    snprintf(out, outsz, "127.0.0.1");
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) != 0)
        return;
    int best = 0;
    for (struct ifaddrs *i = ifa; i; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET)
            continue;
        if (!(i->ifa_flags & IFF_UP) || (i->ifa_flags & IFF_LOOPBACK))
            continue;
        uint32_t a = ntohl(((struct sockaddr_in *)i->ifa_addr)->sin_addr.s_addr);
        /* Prefer typical home/office LAN ranges over e.g. docker bridges */
        int score = 1;
        if ((a >> 16) == 0xC0A8)
            score = 4; /* 192.168/16 */
        else if ((a >> 24) == 10)
            score = 3; /* 10/8 */
        else if ((a >> 20) == 0xAC1)
            score = 2; /* 172.16/12 */
        if (score > best) {
            best = score;
            inet_ntop(AF_INET, &((struct sockaddr_in *)i->ifa_addr)->sin_addr, out, (socklen_t)outsz);
        }
    }
    freeifaddrs(ifa);
}

static int is_local_host(const char *h)
{
    return !*h || strcmp(h, "localhost") == 0 || strncmp(h, "127.", 4) == 0 ||
           strcmp(h, "[::1]") == 0 || strcmp(h, "0.0.0.0") == 0;
}

/* Host headers end up in JSON and the join URL: accept only name/IP chars. */
static int plausible_host(const char *h)
{
    return *h && strspn(h, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:[]") ==
                     strlen(h);
}

/* Origin (scheme://host:port) that other devices should use to reach us. */
static void public_origin(const char *host_header, char *out, size_t outsz)
{
    if (g_cfg->base_url && *g_cfg->base_url) {
        snprintf(out, outsz, "%s", g_cfg->base_url);
        size_t l = strlen(out);
        while (l > 0 && out[l - 1] == '/')
            out[--l] = '\0';
        return;
    }
    char host[256] = "";
    if (plausible_host(host_header))
        snprintf(host, sizeof host, "%s", host_header);
    /* strip port, keeping IPv6 brackets */
    char *colon = host[0] == '[' ? strstr(host, "]:") : strrchr(host, ':');
    if (colon)
        colon[host[0] == '[' ? 1 : 0] = '\0';
    if (is_local_host(host)) {
        char ip[64];
        if (g_cfg->bind_addr && strcmp(g_cfg->bind_addr, "0.0.0.0") != 0 &&
            !is_local_host(g_cfg->bind_addr))
            snprintf(ip, sizeof ip, "%s", g_cfg->bind_addr);
        else
            lan_address(ip, sizeof ip);
        snprintf(out, outsz, "%s://%s:%d", g_tls ? "https" : "http", ip, g_cfg->port);
    } else {
        snprintf(out, outsz, "%s://%s", g_tls ? "https" : "http", host_header); /* keeps the port */
    }
}

/* ---------------- sessions ---------------- */

static session *session_find(const char *code)
{
    for (int i = 0; i < MAX_SESSIONS; i++)
        if (g_sessions[i] && strcmp(g_sessions[i]->code, code) == 0)
            return g_sessions[i];
    return NULL;
}

static void session_destroy(session *s);

static int session_count(const session *s) /* connected devices */
{
    int n = 0;
    for (int i = 0; i < g_cfg->max_devices; i++)
        n += s->dev[i].c != NULL;
    return n;
}

static int session_empty(const session *s) { return session_count(s) == 0; }

static int session_slot_of(const session *s, const char *id)
{
    for (int i = 0; i < g_cfg->max_devices; i++)
        if (strcmp(s->dev[i].id, id) == 0)
            return i;
    return -1;
}

/* A slot for a new device: a never-used one, else that of the device
 * least likely to return. Goes round, so messages still under way to a device that just left
 * don't reach its successor. -1 if everyone is here. */
static int session_free_slot(const session *s)
{
    int best = -1;
    for (int k = 1; k <= g_cfg->max_devices; k++) {
        int i = (s->last_slot + k) % g_cfg->max_devices;
        if (s->dev[i].c)
            continue;
        if (!s->dev[i].id[0])
            return i;
        if (best < 0 || s->dev[i].expected < s->dev[best].expected)
            best = i;
    }
    return best;
}

static session *session_create(void)
{
    int slot = -1, oldest = -1;
    for (int i = 0; i < MAX_SESSIONS && slot < 0; i++) {
        if (!g_sessions[i])
            slot = i;
        else if (session_empty(g_sessions[i]) &&
                 (oldest < 0 || g_sessions[i]->empty_since < g_sessions[oldest]->empty_since))
            oldest = i;
    }
    if (slot < 0 && oldest >= 0) { /* all slots used: recycle the longest-abandoned one */
        session_destroy(g_sessions[oldest]);
        slot = oldest;
    }
    if (slot < 0)
        return NULL;
    session *s = calloc(1, sizeof *s);
    if (!s)
        return NULL;
    do {
        uint8_t r[CODE_LEN];
        random_bytes(r, sizeof r);
        for (int i = 0; i < CODE_LEN; i++)
            s->code[i] = CODE_ALPHABET[r[i] % (sizeof CODE_ALPHABET - 1)];
        s->code[CODE_LEN] = '\0';
    } while (session_find(s->code));
    s->last_slot = g_cfg->max_devices - 1;
    g_sessions[slot] = s;
    return s;
}

static void session_destroy(session *s)
{
    for (int i = 0; i < MAX_SESSIONS; i++)
        if (g_sessions[i] == s)
            g_sessions[i] = NULL;
    logf_("session %s closed", s->code);
    free(s);
}

/* ---------------- output ---------------- */

static void ws_send(conn *c, int opcode, const void *data, size_t len)
{
    if (!c || c->closing)
        return;
    uint8_t hdr[10];
    size_t hl = ws_frame_header(hdr, opcode, len);
    if (buf_reserve(&c->out, hl + len) < 0) {
        c->closing = 1;
        return;
    }
    buf_append(&c->out, hdr, hl);
    buf_append(&c->out, data, len);
}

static void ws_send_text(conn *c, const char *s) { ws_send(c, WS_OP_TEXT, s, strlen(s)); }

static void ws_close(conn *c, unsigned code, const char *reason)
{
    uint8_t p[125];
    size_t rl = strlen(reason);
    if (rl > sizeof p - 2)
        rl = sizeof p - 2;
    p[0] = (uint8_t)(code >> 8);
    p[1] = (uint8_t)code;
    memcpy(p + 2, reason, rl);
    ws_send(c, WS_OP_CLOSE, p, rl + 2);
    c->closing = 1;
}

static void http_respond(conn *c, int status, const char *reason, const char *ctype,
                         const void *body, size_t len, const char *extra)
{
    char hdr[1024];
    int hl = snprintf(hdr, sizeof hdr,
                      "HTTP/1.1 %d %s\r\n"
                      "Content-Type: %s\r\n"
                      "Content-Length: %zu\r\n"
                      "Cache-Control: no-store\r\n"
                      "X-Content-Type-Options: nosniff\r\n"
                      "Referrer-Policy: no-referrer\r\n"
                      "Connection: close\r\n"
                      "%s\r\n",
                      status, reason, ctype, len, extra ? extra : "");
    if (buf_append(&c->out, hdr, (size_t)hl) < 0 || buf_append(&c->out, body, len) < 0)
        c->out.len = c->out.off = 0;
    c->closing = 1;
}

static void http_error(conn *c, int status, const char *reason)
{
    char body[128];
    int n = snprintf(body, sizeof body, "%d %s\n", status, reason);
    http_respond(c, status, reason, "text/plain; charset=utf-8", body, (size_t)n, NULL);
}

/* ---------------- connection lifecycle ---------------- */

/* Sends a server message to every device in the session except `except`. */
static void session_tell(const session *s, const conn *except, const char *msg)
{
    for (int i = 0; i < g_cfg->max_devices; i++)
        if (s->dev[i].c && s->dev[i].c != except)
            ws_send_text(s->dev[i].c, msg);
}

/* Tells about a device coming (to `to`) or going (to everyone, `to` NULL). */
static void send_peer(const session *s, conn *to, const conn *who, int connected)
{
    char msg[128];
    snprintf(msg, sizeof msg, "{\"type\":\"peer\",\"connected\":%s,\"slot\":%d,\"id\":\"%s\"}",
             connected ? "true" : "false", who->slot, who->id);
    if (to)
        ws_send_text(to, msg);
    else
        session_tell(s, who, msg);
}

/* Devices that are here, or gone so recently that they may well come back. */
static int session_members(const session *s)
{
    int n = 0;
    for (int i = 0; i < g_cfg->max_devices; i++)
        n += s->dev[i].c || (s->dev[i].id[0] && time(NULL) < s->dev[i].expected);
    return n;
}

static void session_tell_options(const session *s)
{
    char msg[96];
    snprintf(msg, sizeof msg, "{\"type\":\"options\",\"group\":\"%s\",\"e2e\":%s}",
             GROUP_NAMES[s->group], s->e2e ? "true" : "false");
    session_tell(s, NULL, msg);
}

/* A closed group with at most two devices left is an ordinary session again. */
static void session_shrink(session *s)
{
    if (s->group != GROUP_CLOSED || session_members(s) > 2)
        return;
    s->group = PAIR;
    session_tell_options(s);
}

/* Removes c from its session and tells the other devices. An empty session is
 * kept for a while so devices that lost their connection can come back. */
static void session_detach(conn *c)
{
    session *s = c->sess;
    if (!s)
        return;
    s->dev[c->slot].c = NULL;
    time_t now = time(NULL);
    int wait = g_cfg->session_timeout; /* lost its connection */
    if (c->close_code == CLOSE_LEFT)
        wait = 0;
    else if (c->close_code == CLOSE_GOING_AWAY && wait > RELOAD_TIME)
        wait = RELOAD_TIME;
    s->dev[c->slot].expected = now + wait;
    c->sess = NULL;
    send_peer(s, NULL, c, 0);
    session_shrink(s);
    logf_("session %s: %s left", s->code, c->addr);
    if (session_empty(s)) {
        s->empty_since = time(NULL);
        logf_("session %s: empty, kept for %ds", s->code, g_cfg->session_timeout);
    }
}

static void conn_free(conn *c)
{
    for (int i = 0; i < MAX_CONNS; i++)
        if (g_conns[i] == c)
            g_conns[i] = NULL;
    session_detach(c);
    tls_free(c->tls);
    close(c->fd);
    buf_free(&c->in);
    buf_free(&c->out);
    buf_free(&c->frag);
    free(c);
}

/* ---------------- HTTP handling ---------------- */

static char *g_template; /* contents of --web file, if any */
static size_t g_template_len;

/* The page's scripts, served as /<name>.js (embedded from web/ at build time). */
typedef struct {
    const char *path;
    const unsigned char *data;
    size_t len;
} script;
#define SCRIPT(name) {"/" #name ".js", name##_js, sizeof name##_js - 1} /* minus embed's NUL */
static const script SCRIPTS[] = {SCRIPT(sw), SCRIPT(e2e), SCRIPT(qr), SCRIPT(check)};

static const script *find_script(const char *path)
{
    for (size_t i = 0; i < sizeof SCRIPTS / sizeof SCRIPTS[0]; i++)
        if (strcmp(path, SCRIPTS[i].path) == 0)
            return &SCRIPTS[i];
    return NULL;
}

/* Identifies the page and scripts being served. Pages compare it with the
 * one in "hello" and reload when they are older than the server, so a page
 * left open across a server upgrade never talks an outdated protocol. */
static char g_build[17];

static void compute_build_id(void)
{
    uint64_t h = 0xcbf29ce484222325ull; /* FNV-1a */
    const uint8_t *page = g_template ? (const uint8_t *)g_template : index_html;
    size_t page_len = g_template ? g_template_len : index_html_len;
    for (size_t i = 0; i < page_len; i++)
        h = (h ^ page[i]) * 0x100000001b3ull;
    for (size_t s = 0; s < sizeof SCRIPTS / sizeof SCRIPTS[0]; s++)
        for (size_t i = 0; i < SCRIPTS[s].len; i++)
            h = (h ^ SCRIPTS[s].data[i]) * 0x100000001b3ull;
    snprintf(g_build, sizeof g_build, "%016llx", (unsigned long long)h);
}

static buffer g_page; /* the page with {{VERSION}} and {{BUILD}} filled in */

static void render_page(void)
{
    const char *src = g_template ? g_template : (const char *)index_html;
    size_t len = g_template ? g_template_len : index_html_len;
    static const struct { const char *ph; const char *val; } subst[] = {
        {"{{VERSION}}", EZX_VERSION}, {"{{BUILD}}", g_build}};
    for (size_t i = 0; i < len;) {
        size_t k;
        for (k = 0; k < sizeof subst / sizeof subst[0]; k++)
            if (strncmp(src + i, subst[k].ph, strlen(subst[k].ph)) == 0)
                break;
        if (k < sizeof subst / sizeof subst[0]) {
            buf_append(&g_page, subst[k].val, strlen(subst[k].val));
            i += strlen(subst[k].ph);
        } else {
            buf_append(&g_page, src + i++, 1);
        }
    }
}

static void serve_index(conn *c)
{
    http_respond(c, 200, "OK", "text/html; charset=utf-8", g_page.d, g_page.len,
                 "Content-Security-Policy: default-src 'self'; img-src 'self' data: blob:; "
                 "style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
                 "connect-src 'self' ws: wss:\r\n");
}

/* Client ids are opaque tokens: [A-Za-z0-9_-], at most 64 characters. */
static int valid_client_id(const char *s)
{
    if (!*s)
        return 0;
    for (; *s; s++)
        if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || (*s >= '0' && *s <= '9') ||
              *s == '-' || *s == '_'))
            return 0;
    return 1;
}

/* The id other devices know a device by, derived from its client id. The client
 * id itself stays secret: whoever has it can take over the device's slot. */
static void public_id(const char *code, const char *client_id, char out[25])
{
    uint8_t in[80], digest[20];
    int n = 0;
    if (*client_id) {
        n = snprintf((char *)in, sizeof in, "%s:%s", code, client_id);
    } else { /* a client without an id can't come back: any unique one will do */
        n = 20;
        random_bytes(in, 20);
    }
    sha1(in, (size_t)n, digest);
    for (int i = 0; i < 12; i++)
        snprintf(out + 2 * i, 3, "%02x", digest[i]);
}

static void normalize_code(char *s)
{
    for (; *s; s++)
        if (*s >= 'a' && *s <= 'z')
            *s = (char)(*s - 'a' + 'A');
}

/* Tells the page why it can't join (it shows `message`) and closes. */
static void ws_refuse(conn *c, const char *code, const char *message, unsigned close_code)
{
    char msg[256];
    snprintf(msg, sizeof msg, "{\"type\":\"error\",\"code\":\"%s\",\"message\":\"%s\"}", code,
             message);
    ws_send_text(c, msg);
    ws_close(c, close_code, code);
}

static void ws_upgrade(conn *c, const http_request *req)
{
    if (!req->upgrade_ws || !req->connection_up || !req->ws_key[0]) {
        http_error(c, 400, "Bad Request");
        return;
    }
    if (req->ws_version != 13) {
        http_respond(c, 426, "Upgrade Required", "text/plain", "", 0,
                     "Sec-WebSocket-Version: 13\r\n");
        return;
    }
    char accept[29];
    ws_accept_key(req->ws_key, accept);
    char resp[256];
    int rl = snprintf(resp, sizeof resp,
                      "HTTP/1.1 101 Switching Protocols\r\n"
                      "Upgrade: websocket\r\n"
                      "Connection: Upgrade\r\n"
                      "Sec-WebSocket-Accept: %s\r\n\r\n",
                      accept);
    buf_append(&c->out, resp, (size_t)rl);
    c->is_ws = 1;
    c->last_rx = c->last_ping = time(NULL);

    char code[32] = "";
    query_param(req->query, "s", code, sizeof code);
    normalize_code(code);
    char cid[65] = "";
    if (query_param(req->query, "c", cid, sizeof cid) <= 0 || !valid_client_id(cid))
        cid[0] = '\0';

    session *s;
    int slot;
    if (code[0]) {
        s = session_find(code);
        if (!s) {
            ws_refuse(c, "not_found", "Session not found or expired", 4004);
            return;
        }
        /* The same device reconnecting replaces its old connection, which may
         * not have noticed yet that the network went away. */
        public_id(s->code, cid, c->id);
        slot = session_slot_of(s, c->id);
        conn *old = slot >= 0 ? s->dev[slot].c : NULL;
        if (old) {
            logf_("session %s: %s reconnected, replacing its old connection", s->code, c->addr);
            session_detach(old);
            ws_close(old, 4001, "replaced");
        }
        if (s->group == GROUP_CLOSED && slot < 0) {
            ws_refuse(c, "closed", "This session is closed to new devices", 4009);
            return;
        }
        if (s->group == PAIR && session_count(s) >= 2 && slot >= 0 && s->dev[slot].member) {
            /* the group shrank to two while this device was away: it's a group again */
            s->group = GROUP_CLOSED;
            session_tell_options(s);
        }
        /* a newcomer doesn't get the place of a device that lost its connection */
        int taken = s->group == PAIR || slot >= 0 ? session_count(s) : session_members(s);
        if (taken >= (s->group == PAIR ? 2 : g_cfg->max_devices)) {
            ws_refuse(c, "full", s->group == PAIR ? "This session already has two devices"
                                                  : "This session is full", 4009);
            return;
        }
        if (slot < 0)
            slot = s->last_slot = session_free_slot(s);
    } else {
        s = session_create();
        if (!s) {
            ws_refuse(c, "busy", "Server is busy, try again later", 1013);
            return;
        }
        slot = s->last_slot = 0;
        public_id(s->code, cid, c->id);
        memcpy(s->owner, c->id, sizeof s->owner);
        logf_("session %s created by %s", s->code, c->addr);
    }
    s->dev[slot].c = c;
    if (strcmp(s->dev[slot].id, c->id) != 0)
        s->dev[slot].member = 0;
    memcpy(s->dev[slot].id, c->id, sizeof c->id);
    if (s->group != PAIR)
        s->dev[slot].member = 1;
    c->slot = slot;
    c->sess = s;

    char origin[320], msg[900];
    public_origin(req->host, origin, sizeof origin);
    snprintf(msg, sizeof msg,
             "{\"type\":\"hello\",\"session\":\"%s\",\"url\":\"%s/?s=%s\",\"version\":\"%s\","
             "\"build\":\"%s\",\"slot\":%d,\"id\":\"%s\",\"owner\":%s,\"group\":\"%s\",\"e2e\":%s,"
             "\"max\":%d}",
             s->code, origin, s->code, EZX_VERSION, g_build, slot, c->id,
             strcmp(c->id, s->owner) == 0 ? "true" : "false", GROUP_NAMES[s->group],
             s->e2e ? "true" : "false", g_cfg->max_devices);
    ws_send_text(c, msg);

    for (int i = 0; i < g_cfg->max_devices; i++) {
        conn *other = s->dev[i].c;
        if (!other || other == c)
            continue;
        send_peer(s, c, other, 1);
        send_peer(s, other, c, 1);
    }
    logf_("session %s: %s joined (%d connected)", s->code, c->addr, session_count(s));
}

static void handle_http(conn *c)
{
    if (c->closing)
        return;
    http_request req;
    int hl = http_parse_request((const char *)c->in.d, c->in.len, &req);
    if (hl > HTTP_MAX_HEAD || (hl == 0 && c->in.len > HTTP_MAX_HEAD)) {
        http_error(c, 431, "Request Header Fields Too Large");
        return;
    }
    if (hl == 0)
        return;
    if (hl < 0) {
        http_error(c, 400, "Bad Request");
        return;
    }
    /* keep any bytes after the head (a WebSocket client may pipeline frames) */
    memmove(c->in.d, c->in.d + hl, c->in.len - (size_t)hl);
    c->in.len -= (size_t)hl;

    int is_get = strcmp(req.method, "GET") == 0, is_head = strcmp(req.method, "HEAD") == 0;
    if (c->redirect_https) {
        char origin[320], loc[2000];
        if (req.host[0])
            snprintf(origin, sizeof origin, "https://%s", req.host);
        else
            public_origin("", origin, sizeof origin);
        snprintf(loc, sizeof loc, "Location: %s%s%s%s\r\n", origin, req.path,
                 req.query[0] ? "?" : "", req.query);
        http_respond(c, 301, "Moved Permanently", "text/plain", "Use HTTPS\n", 10, loc);
        return;
    }
    if (!is_get && !is_head) {
        http_error(c, 405, "Method Not Allowed");
        return;
    }
    const script *js;
    if (strcmp(req.path, "/") == 0 || strcmp(req.path, "/index.html") == 0)
        serve_index(c);
    else if ((js = find_script(req.path)))
        http_respond(c, 200, "OK", "text/javascript; charset=utf-8", js->data, js->len, NULL);
    else if (strcmp(req.path, "/ws") == 0 && is_get)
        ws_upgrade(c, &req);
    else if (strcmp(req.path, "/health") == 0)
        http_respond(c, 200, "OK", "text/plain", "ok\n", 3, NULL);
    else
        http_error(c, 404, "Not Found");

    if (is_head && !c->is_ws) { /* drop the body, keep the headers */
        uint8_t *sep = memmem(c->out.d + c->out.off, out_pending(c), "\r\n\r\n", 4);
        if (sep)
            c->out.len = (size_t)(sep - c->out.d) + 4;
    }
}

/* ---------------- WebSocket handling ---------------- */

/* Messages between devices start with one character: the slot they are for. It
 * is replaced by the sender's slot; the rest is passed on unchanged. */
static void relay(conn *c, int opcode, uint8_t *data, size_t len)
{
    if (!c->sess || len < 1 || data[0] < FIRST_SLOT || data[0] >= FIRST_SLOT + g_cfg->max_devices)
        return;
    conn *to = c->sess->dev[data[0] - FIRST_SLOT].c;
    if (!to || to == c)
        return;
    data[0] = (uint8_t)(FIRST_SLOT + c->slot);
    ws_send(to, opcode, data, len);
}

/* {"type":"options","group":<bool>,"e2e":<bool>} from the session's owner. */
static void set_options(conn *c, const uint8_t *msg, size_t len)
{
    session *s = c->sess;
    if (!s || strcmp(c->id, s->owner) != 0)
        return;
    if (memmem(msg, len, "\"group\":true", 12) && g_cfg->max_devices > 2) {
        s->group = GROUP_OPEN;
        for (int i = 0; i < g_cfg->max_devices; i++)
            s->dev[i].member |= s->dev[i].c != NULL;
    } else if (s->group == GROUP_OPEN) /* whoever is in the group stays in it */
        s->group = session_members(s) > 2 ? GROUP_CLOSED : PAIR;
    s->e2e = memmem(msg, len, "\"e2e\":true", 10) != NULL;
    session_tell_options(s);
}

/* Some device in c's session is too far behind to take more data. */
static int peers_saturated(const conn *c)
{
    const session *s = c->sess;
    size_t limit = s && s->group != PAIR ? OUT_HIGH_WATER_GROUP : OUT_HIGH_WATER;
    for (int i = 0; s && i < g_cfg->max_devices; i++)
        if (s->dev[i].c && s->dev[i].c != c && out_pending(s->dev[i].c) > limit)
            return 1;
    return 0;
}

static void handle_ws(conn *c)
{
    size_t pos = 0;
    while (!c->closing && pos < c->in.len) {
        ws_frame f;
        long n = ws_parse_frame(c->in.d + pos, c->in.len - pos, WS_MAX_MSG, 1, &f);
        if (n == 0)
            break;
        if (n < 0) {
            ws_close(c, n == WS_ERR_TOO_BIG ? 1009 : 1002,
                     n == WS_ERR_TOO_BIG ? "message too big" : "protocol error");
            break;
        }
        pos += (size_t)n;
        c->last_rx = time(NULL);

        switch (f.opcode) {
        case WS_OP_TEXT:
        case WS_OP_BINARY:
            if (c->frag_op) {
                ws_close(c, 1002, "expected continuation");
                break;
            }
            if (f.fin && f.opcode == WS_OP_TEXT && f.len == sizeof APP_PING - 1 &&
                memcmp(f.payload, APP_PING, sizeof APP_PING - 1) == 0) {
                /* the page checking that its connection is alive (browsers can't
                 * send WebSocket pings themselves); answered here, not relayed */
                ws_send_text(c, "{\"type\":\"pong\"}");
            } else if (f.fin && f.opcode == WS_OP_TEXT && f.len > sizeof APP_OPTIONS - 1 &&
                       memcmp(f.payload, APP_OPTIONS, sizeof APP_OPTIONS - 1) == 0) {
                set_options(c, f.payload, (size_t)f.len);
            } else if (f.fin) {
                relay(c, f.opcode, f.payload, (size_t)f.len);
            } else {
                c->frag_op = f.opcode;
                c->frag.len = 0;
                buf_append(&c->frag, f.payload, (size_t)f.len);
            }
            break;
        case WS_OP_CONT:
            if (!c->frag_op) {
                ws_close(c, 1002, "unexpected continuation");
                break;
            }
            if (c->frag.len + f.len > WS_MAX_MSG) {
                ws_close(c, 1009, "message too big");
                break;
            }
            buf_append(&c->frag, f.payload, (size_t)f.len);
            if (f.fin) {
                relay(c, c->frag_op, c->frag.d, c->frag.len);
                c->frag_op = 0;
                c->frag.len = 0;
            }
            break;
        case WS_OP_PING:
            ws_send(c, WS_OP_PONG, f.payload, (size_t)f.len);
            break;
        case WS_OP_PONG:
            break;
        case WS_OP_CLOSE:
            if (f.len >= 2)
                c->close_code = (unsigned)f.payload[0] << 8 | f.payload[1];
            ws_send(c, WS_OP_CLOSE, f.payload, f.len >= 2 ? 2 : 0);
            c->closing = 1;
            break;
        }
    }
    memmove(c->in.d, c->in.d + pos, c->in.len - pos);
    c->in.len -= pos;
}

/* ---------------- socket I/O ---------------- */

/* > 0 bytes, 0 = would block, -1 = closed or failed */
static long io_read(conn *c, void *buf, size_t n)
{
    if (c->tls)
        return tls_read(c->tls, buf, n);
    ssize_t r = recv(c->fd, buf, n, 0);
    if (r > 0)
        return r;
    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
        return 0;
    return -1;
}

static long io_write(conn *c, const void *buf, size_t n)
{
    if (c->tls)
        return tls_write(c->tls, buf, n);
    ssize_t w = send(c->fd, buf, n, MSG_NOSIGNAL);
    if (w >= 0)
        return w;
    return (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) ? 0 : -1;
}

/* Advances a TLS connection that is still being set up. Returns -1 to drop,
 * 0 while waiting, 1 once application data can flow. */
static int tls_progress(conn *c)
{
    if (c->tls_state == TS_DETECT) {
        /* A TLS ClientHello starts with 0x16; anything else is plain HTTP. */
        uint8_t b;
        ssize_t r = recv(c->fd, &b, 1, MSG_PEEK);
        if (r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
            return -1;
        if (r < 0)
            return 0;
        if (b != 0x16) {
            c->tls_state = TS_PLAIN;
            c->redirect_https = 1;
            return 1;
        }
        c->tls = tls_new(c->fd);
        if (!c->tls)
            return -1;
        c->tls_state = TS_HANDSHAKE;
    }
    if (c->tls_state == TS_HANDSHAKE) {
        int want = TLS_WANT_READ;
        int r = tls_handshake(c->tls, &want);
        if (r < 0)
            return -1;
        if (r == 0) {
            c->tls_want = want;
            return 0;
        }
        c->tls_state = TS_READY;
    }
    return 1;
}

/* Returns -1 if the connection should be dropped. */
static int conn_read(conn *c)
{
    for (int iter = 0; iter < 4; iter++) {
        if (buf_reserve(&c->in, READ_CHUNK) < 0)
            return -1;
        long r = io_read(c, c->in.d + c->in.len, READ_CHUNK);
        if (r <= 0)
            return r;
        c->in.len += (size_t)r;
        if (!c->is_ws)
            handle_http(c);
        if (c->is_ws) /* also handles frames pipelined right after the upgrade */
            handle_ws(c);
        if (c->closing)
            return 0;
        /* honour back-pressure: stop reading once a receiver is saturated */
        if (peers_saturated(c))
            return 0;
        if ((size_t)r < READ_CHUNK && !tls_pending(c->tls))
            return 0;
    }
    return 0;
}

static int conn_flush(conn *c)
{
    while (out_pending(c) > 0) {
        long w = io_write(c, c->out.d + c->out.off, out_pending(c));
        if (w <= 0)
            return (int)w;
        c->out.off += (size_t)w;
    }
    c->out.len = c->out.off = 0;
    /* Free large idle buffers so a finished transfer doesn't pin memory. */
    if (c->out.cap > (1u << 20)) {
        free(c->out.d);
        c->out.d = NULL;
        c->out.cap = 0;
    }
    return c->closing ? -1 : 0;
}

static void set_nonblocking(int fd)
{
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    fcntl(fd, F_SETFD, FD_CLOEXEC);
}

static void accept_new(int lfd)
{
    for (;;) {
        struct sockaddr_storage sa;
        socklen_t sl = sizeof sa;
        int fd = accept(lfd, (struct sockaddr *)&sa, &sl);
        if (fd < 0)
            return;
        int slot = -1;
        for (int i = 0; i < MAX_CONNS && slot < 0; i++)
            if (!g_conns[i])
                slot = i;
        conn *c = slot >= 0 ? calloc(1, sizeof *c) : NULL;
        if (!c) {
            close(fd);
            continue;
        }
        set_nonblocking(fd);
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        c->fd = fd;
        c->tls_state = g_tls ? TS_DETECT : TS_PLAIN;
        c->created = c->last_rx = time(NULL);
        if (sa.ss_family == AF_INET)
            inet_ntop(AF_INET, &((struct sockaddr_in *)&sa)->sin_addr, c->addr, sizeof c->addr);
        else if (sa.ss_family == AF_INET6)
            inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&sa)->sin6_addr, c->addr,
                      sizeof c->addr);
        g_conns[slot] = c;
    }
}

static void housekeeping(void)
{
    time_t now = time(NULL);
    for (int i = 0; i < MAX_SESSIONS; i++) {
        session *s = g_sessions[i];
        if (s && session_empty(s) && now - s->empty_since >= g_cfg->session_timeout)
            session_destroy(s);
        else if (s)
            session_shrink(s);
    }
    for (int i = 0; i < MAX_CONNS; i++) {
        conn *c = g_conns[i];
        if (!c)
            continue;
        if (!c->is_ws) {
            if (now - c->created > HTTP_TIMEOUT)
                conn_free(c);
            continue;
        }
        if (now - c->last_rx > WS_TIMEOUT) {
            logf_("connection %s timed out", c->addr);
            conn_free(c);
        } else if (now - c->last_rx >= WS_PING_INTERVAL &&
                   now - c->last_ping >= WS_PING_INTERVAL) {
            ws_send(c, WS_OP_PING, "", 0);
            c->last_ping = now;
        }
    }
}

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

static int open_listener(const server_config *cfg)
{
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)cfg->port);
    if (inet_pton(AF_INET, cfg->bind_addr, &sa.sin_addr) != 1) {
        fprintf(stderr, "invalid bind address: %s\n", cfg->bind_addr);
        return -1;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }
    set_nonblocking(fd);
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) < 0 || listen(fd, 64) < 0) {
        fprintf(stderr, "cannot listen on %s:%d: %s\n", cfg->bind_addr, cfg->port,
                strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

static void print_banner(const server_config *cfg)
{
    char origin[320];
    public_origin("", origin, sizeof origin);
    printf("\n  ezxfer %s - browser file transfer\n\n", EZX_VERSION);
    printf("  Open on this computer:  %s://localhost:%d/\n", g_tls ? "https" : "http", cfg->port);
    printf("  Open on other devices:  %s/\n", origin);
    if (cfg->redirect_page)
        printf("  Redirect page:          %s\n", cfg->redirect_page);
    printf("\n");
    fflush(stdout);
}

static int load_template(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "cannot open %s: %s\n", path, strerror(errno));
        return -1;
    }
    buffer b = {0};
    char tmp[8192];
    size_t n;
    while ((n = fread(tmp, 1, sizeof tmp, f)) > 0)
        buf_append(&b, tmp, n);
    fclose(f);
    g_template = (char *)b.d;
    g_template_len = b.len;
    return 0;
}

int server_run(const server_config *cfg)
{
    g_cfg = cfg;
    if (cfg->web_file && load_template(cfg->web_file) < 0)
        return 1;
    compute_build_id();
    render_page();
    if (cfg->tls_cert) {
        char err[512];
        if (tls_init(cfg->tls_cert, cfg->tls_key, err, sizeof err) < 0) {
            fprintf(stderr, "%s\n", err);
            return 1;
        }
        g_tls = 1;
    }
    int lfd = open_listener(cfg);
    if (lfd < 0)
        return 1;

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    /* closing the terminal stops us cleanly too, unless started with nohup */
    struct sigaction hup;
    if (sigaction(SIGHUP, NULL, &hup) == 0 && hup.sa_handler != SIG_IGN)
        sigaction(SIGHUP, &sa, NULL);

    if (cfg->redirect_page) { /* after the signal handlers, so it is always removed */
        char origin[320], url[330], err[512];
        public_origin("", origin, sizeof origin);
        snprintf(url, sizeof url, "%s/", origin);
        if (redirect_page_create(cfg->redirect_page, url, !(cfg->base_url && *cfg->base_url), err,
                                 sizeof err) < 0) {
            fprintf(stderr, "%s\n", err);
            close(lfd);
            return 1;
        }
    }

    if (!cfg->quiet)
        print_banner(cfg);

    static struct pollfd pfd[MAX_CONNS + 1];
    static conn *pconn[MAX_CONNS + 1];
    time_t last_hk = time(NULL);

    static uint8_t force_read[MAX_CONNS + 1];
    while (!g_stop) {
        int n = 0, timeout = 1000;
        pfd[n].fd = lfd;
        pfd[n].events = POLLIN;
        pconn[n++] = NULL;
        for (int i = 0; i < MAX_CONNS; i++) {
            conn *c = g_conns[i];
            if (!c)
                continue;
            short ev = 0;
            force_read[n] = 0;
            if (c->tls_state == TS_DETECT) {
                ev = POLLIN;
            } else if (c->tls_state == TS_HANDSHAKE) {
                ev = c->tls_want == TLS_WANT_WRITE ? POLLOUT : POLLIN;
            } else {
                if (!c->closing && !peers_saturated(c)) {
                    ev |= POLLIN;
                    /* decrypted data already inside OpenSSL won't wake poll() */
                    if (tls_pending(c->tls)) {
                        force_read[n] = 1;
                        timeout = 0;
                    }
                }
                if (out_pending(c) > 0 || c->closing)
                    ev |= POLLOUT;
            }
            pfd[n].fd = c->fd;
            pfd[n].events = ev;
            pfd[n].revents = 0;
            pconn[n++] = c;
        }

        int r = poll(pfd, (nfds_t)n, timeout);
        if (r < 0 && errno != EINTR) {
            perror("poll");
            break;
        }
        if (r >= 0) {
            if (pfd[0].revents & POLLIN)
                accept_new(lfd);
            for (int i = 1; i < n; i++) {
                conn *c = pconn[i];
                short re = pfd[i].revents;
                if (force_read[i])
                    re |= POLLIN;
                if (!re)
                    continue;
                int drop = 0;
                if (c->tls_state == TS_DETECT || c->tls_state == TS_HANDSHAKE) {
                    int st = tls_progress(c);
                    if (st < 0) {
                        conn_free(c);
                        continue;
                    }
                    if (st == 0)
                        continue;
                    re |= POLLIN; /* the first request may already be buffered */
                }
                if (re & POLLIN)
                    drop = conn_read(c) < 0;
                else if (re & (POLLERR | POLLHUP | POLLNVAL))
                    drop = 1;
                if (!drop && (out_pending(c) > 0 || c->closing))
                    drop = conn_flush(c) < 0;
                if (drop)
                    conn_free(c);
            }
            /* Opportunistically flush peers that were written to this round */
            for (int i = 0; i < MAX_CONNS; i++) {
                conn *c = g_conns[i];
                if (c && out_pending(c) > 0 && !c->closing && conn_flush(c) < 0)
                    conn_free(c);
            }
        }
        time_t now = time(NULL);
        if (now != last_hk) {
            housekeeping();
            last_hk = now;
        }
    }

    for (int i = 0; i < MAX_CONNS; i++)
        if (g_conns[i])
            conn_free(g_conns[i]);
    for (int i = 0; i < MAX_SESSIONS; i++)
        if (g_sessions[i])
            session_destroy(g_sessions[i]);
    redirect_page_remove();
    close(lfd);
    free(g_template);
    buf_free(&g_page);
    tls_cleanup();
    if (!cfg->quiet)
        fprintf(stderr, "\nbye\n");
    return 0;
}
