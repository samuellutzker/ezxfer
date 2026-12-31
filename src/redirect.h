#ifndef PLOPP_REDIRECT_H
#define PLOPP_REDIRECT_H

#include <stddef.h>

/* A small HTML page, written into another web server's document root while
 * Plopp runs, that sends visitors on to Plopp (--redirect-page). */

/* Writes the page to `path`. It leads to `url`; with `keep_host`, to the host
 * name the visitor used, with url's scheme and port. Replaces a page left
 * behind by an earlier run, but never any other file. Returns 0, or -1 with a
 * message in `err`. */
int redirect_page_create(const char *path, const char *url, int keep_host, char *err,
                         size_t errsz);

/* Deletes the page again, unless the file has been changed since. */
void redirect_page_remove(void);

#endif
