#include "room.h"

#include <stdio.h>
#include <string.h>

void room_init(room *r, int max_devices, int timeout)
{
    memset(r, 0, sizeof *r);
    r->max_devices = max_devices;
    r->timeout = timeout;
    r->last_slot = max_devices - 1; /* the first device gets slot 0 */
}

int room_count(const room *r)
{
    int n = 0;
    for (int i = 0; i < r->max_devices; i++)
        n += r->dev[i].conn != NULL;
    return n;
}

int room_members(const room *r, time_t now)
{
    int n = 0;
    for (int i = 0; i < r->max_devices; i++)
        n += r->dev[i].conn || (r->dev[i].id[0] && now < r->dev[i].expected);
    return n;
}

int room_slot_of(const room *r, const char *id)
{
    for (int i = 0; i < r->max_devices; i++)
        if (strcmp(r->dev[i].id, id) == 0)
            return i;
    return -1;
}

/* A slot for a new device: a never-used one, else that of the device least
 * likely to return. Goes round, so messages still under way to a device that
 * just left don't reach its successor. -1 if everyone is here. */
static int free_slot(const room *r)
{
    int best = -1;
    for (int k = 1; k <= r->max_devices; k++) {
        int i = (r->last_slot + k) % r->max_devices;
        if (r->dev[i].conn)
            continue;
        if (!r->dev[i].id[0])
            return i;
        if (best < 0 || r->dev[i].expected < r->dev[best].expected)
            best = i;
    }
    return best;
}

int room_join(room *r, const char *id, void *conn, time_t now)
{
    int slot = room_slot_of(r, id);
    if (r->group == GROUP_CLOSED && slot < 0)
        return ROOM_IS_CLOSED;
    /* the group shrank to two while this member was away: it's a group again */
    int regroup = r->group == PAIR && room_count(r) >= 2 && slot >= 0 && r->dev[slot].member;
    /* a newcomer to a group doesn't get the place of a device that lost its connection */
    int taken = r->group == PAIR || slot >= 0 ? room_count(r) : room_members(r, now);
    if (taken >= (r->group == PAIR && !regroup ? 2 : r->max_devices))
        return ROOM_FULL;
    if (regroup)
        r->group = GROUP_CLOSED;
    if (slot < 0) {
        slot = r->last_slot = free_slot(r);
        snprintf(r->dev[slot].id, sizeof r->dev[slot].id, "%s", id);
        r->dev[slot].member = 0;
    }
    r->dev[slot].conn = conn;
    if (r->group != PAIR)
        r->dev[slot].member = 1;
    return slot;
}

void room_leave(room *r, int slot, int how, time_t now)
{
    int wait = how == LEFT ? 0 : r->timeout;
    if (how == PAGE_CLOSED && wait > RELOAD_TIME)
        wait = RELOAD_TIME;
    r->dev[slot].conn = NULL;
    r->dev[slot].expected = now + wait;
}

void room_set_group(room *r, int open, time_t now)
{
    if (open && r->max_devices > 2) {
        r->group = GROUP_OPEN;
        for (int i = 0; i < r->max_devices; i++)
            r->dev[i].member |= r->dev[i].conn != NULL;
    } else if (r->group == GROUP_OPEN) {
        r->group = GROUP_CLOSED;
        room_shrink(r, now);
    }
}

int room_shrink(room *r, time_t now)
{
    if (r->group != GROUP_CLOSED || room_members(r, now) > 2)
        return 0;
    r->group = PAIR;
    return 1;
}
