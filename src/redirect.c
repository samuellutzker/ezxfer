#define _GNU_SOURCE
#include "redirect.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Every page starts with this; a file that doesn't is not ours to touch. */
#define MARKER "<!DOCTYPE html>\n<!-- ezxfer redirect page: written by ezxfer, " \
               "replaced and deleted without asking -->\n"

static const char *g_path; /* set while our page exists */
static char g_page[5120]; /* fits the longest escaped url, twice */

/* Reads up to sz - 1 bytes of a regular file as a string. Returns 0, or -1 with errno. */
static int read_file(const char *path, char *out, size_t sz)
{
    struct stat st;
    if (lstat(path, &st) < 0)
        return -1;
    if (!S_ISREG(st.st_mode)) {
        errno = EEXIST;
        return -1;
    }
    FILE *f = fopen(path, "rb");
    if (!f)
        return -1;
    out[fread(out, 1, sz - 1, f)] = '\0';
    fclose(f);
    return 0;
}

static int write_all(int fd, const char *p, size_t len)
{
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n < 0)
            return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

/* Escapes text for use in a double-quoted HTML attribute. */
static void html_escape(const char *s, char *out, size_t sz)
{
    size_t n = 0;
    for (; *s && n + 7 < sz; s++)
        n += (size_t)(strchr("&\"<>", *s) ? snprintf(out + n, sz - n, "&#%d;", *s)
                                          : snprintf(out + n, sz - n, "%c", *s));
    out[n] = '\0';
}

int redirect_page_create(const char *path, const char *url, int keep_host, char *err, size_t errsz)
{
    char href[2048], meta[2200] = "", old[sizeof MARKER];
    html_escape(url, href, sizeof href);
    if (!keep_host) /* works without scripts */
        snprintf(meta, sizeof meta, "<meta http-equiv=\"refresh\" content=\"0; url=%s\">\n", href);
    snprintf(g_page, sizeof g_page,
             MARKER "<meta charset=\"utf-8\">\n"
             "<meta name=\"viewport\" content=\"width=device-width\">\n"
             "%s<title>ezxfer</title>\n"
             "<p><a id=\"go\" href=\"%s\">Continue to ezxfer</a></p>\n%s",
             meta, href,
             keep_host ? "<script>\n"
                         "const go = document.getElementById('go');\n"
                         "go.hostname = location.hostname;\n"
                         "location.replace(go.href);\n"
                         "</script>\n"
                       : "");

    if (read_file(path, old, sizeof old) == 0) {
        if (strcmp(old, MARKER) != 0) {
            snprintf(err, errsz, "%s exists and is not an ezxfer redirect page; not overwriting it",
                     path);
            return -1;
        }
        unlink(path); /* if this fails, so does open() */
    } else if (errno != ENOENT) {
        snprintf(err, errsz, "cannot replace %s: %s", path, strerror(errno));
        return -1;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (fd < 0) {
        snprintf(err, errsz, "cannot create %s: %s", path, strerror(errno));
        return -1;
    }
    /* the web server must be able to read it, whatever our umask */
    int failed = fchmod(fd, 0644) < 0 || write_all(fd, g_page, strlen(g_page)) < 0;
    if (failed)
        snprintf(err, errsz, "cannot write %s: %s", path, strerror(errno));
    if (close(fd) < 0 && !failed) {
        snprintf(err, errsz, "cannot write %s: %s", path, strerror(errno));
        failed = 1;
    }
    if (failed) {
        unlink(path);
        return -1;
    }
    g_path = path;
    return 0;
}

void redirect_page_remove(void)
{
    char now[sizeof g_page + 1];
    if (g_path && read_file(g_path, now, sizeof now) == 0 && strcmp(now, g_page) == 0)
        unlink(g_path);
    g_path = NULL;
}
