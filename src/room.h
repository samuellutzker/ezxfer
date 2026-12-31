#ifndef PLOPP_ROOM_H
#define PLOPP_ROOM_H

#include <time.h>

/* Who is in a session, who may join, and when a group becomes an ordinary
 * session again. Pure rules: no I/O, and the caller supplies the time. */

/* Slots are addressed by one character from '0' on; '{' marks server messages. */
#define MAX_DEVICES 64
#define DEVICE_ID_LEN 24
#define RELOAD_TIME 15 /* seconds a closed page has to come back, if it was a reload */

/* PAIR: two devices. GROUP_CLOSED: only devices that were in the group. */
enum { PAIR, GROUP_OPEN, GROUP_CLOSED };

/* How a device went away, which tells how likely it is to come back. */
enum { LEFT, PAGE_CLOSED, CONNECTION_LOST };

/* Refusals, returned by room_join() in place of a slot. */
enum { ROOM_FULL = -1, ROOM_IS_CLOSED = -2 };

typedef struct {
    int max_devices; /* in a group; 2: no groups */
    int timeout;     /* seconds a device that lost its connection is expected back */
    int group;       /* PAIR, ... */
    int last_slot;   /* most recently assigned */
    struct {
        void *conn;                 /* the caller's connection; NULL while away */
        char id[DEVICE_ID_LEN + 1]; /* kept, so a returning device gets its slot back */
        int member;                 /* was here while this was a group: may always return */
        time_t expected;            /* once gone: until then it may well come back */
    } dev[MAX_DEVICES]; /* the first max_devices are used */
} room;

void room_init(room *r, int max_devices, int timeout);

int room_count(const room *r);               /* devices that are here */
int room_members(const room *r, time_t now); /* ...or gone so recently that they may come back */
int room_slot_of(const room *r, const char *id); /* -1 if unknown */

/* Lets device `id` in and returns its slot, or a refusal. If it is still here
 * with an old connection, let that one leave first. A member that returns to a
 * group that shrank to two makes it a group again: compare r->group. */
int room_join(room *r, const char *id, void *conn, time_t now);

void room_leave(room *r, int slot, int how, time_t now);

/* Opens or closes the group. Closed with at most two members, it's a pair. */
void room_set_group(room *r, int open, time_t now);

/* Turns a closed group with at most two members left into a pair. Returns 1 if
 * it did. Call after a device left, and regularly, as time makes members leave. */
int room_shrink(room *r, time_t now);

#endif
