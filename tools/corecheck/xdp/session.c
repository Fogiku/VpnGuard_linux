#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "session.h"

/* In-memory and kernel adapters both provide private arrays. No writers or
 * packet runs may overlap a transition or a read. No retired slot is reused. */
static int get(struct vg_session *s, enum vg_map map, __u32 key, void *out)
{
    return s->io.get(s->io.context, map, key, out);
}

static int put(struct vg_session *s, enum vg_map map, __u32 key, const void *value)
{
    return s->io.put(s->io.context, map, key, value);
}

static int fail(struct vg_session *s)
{
    s->failed = 1;
    return -1;
}

static int active(struct vg_session *s, __u64 expected)
{
    __u64 stamp;
    return !get(s, ACTIVE, 0, &stamp) && stamp == expected;
}

int vg_start(struct vg_session *s, struct vg_io io, int cpus, __u32 owner, __u32 device)
{
    *s = (struct vg_session){.io = io, .owner = owner, .ifindex = device};
    if (!io.get || !io.put || !device || !owner || cpus < 1 || cpus > 4096 ||
        !active(s, 0))
        return fail(s);
    s->cpus = cpus;
    s->scratch = calloc(s->cpus, sizeof(*s->scratch));
    return s->scratch ? 0 : fail(s);
}

void vg_stop(struct vg_session *s)
{
    free(s->scratch);
    *s = (struct vg_session){.failed = 1};
}

static int matches(struct vg_session *s, const struct vg_slot *wanted)
{
    struct vg_slot found;
    return !get(s, SLOTS, wanted->stamp & 1, &found) &&
           !memcmp(&found, wanted, sizeof(found));
}

static int counters(struct vg_session *s, __u64 stamp, int blank)
{
    if (get(s, COUNTS, stamp & 1, s->scratch))
        return -1;
    struct vg_stats initial = {.stamp = stamp};
    for (__u32 i = 0; i < s->cpus; i++) {
        struct vg_stats *v = s->scratch + i;
        if (v->stamp != stamp || (blank && memcmp(v, &initial, sizeof(*v))))
            return -1;
    }
    return 0;
}

static int publish(struct vg_session *s, const struct vg_slot *slot)
{
    if (!active(s, s->current.stamp) || put(s, ACTIVE, 0, &slot->stamp) ||
        !active(s, slot->stamp) || !matches(s, slot))
        return fail(s); /* Ambiguous result. Stop, close private FDs, no retry. */
    s->current = *slot;
    return 0;
}

int vg_stage(struct vg_session *s, __u64 stamp, __u16 mtu, __u16 rate)
{
    struct vg_slot slot = {stamp, s->ifindex, VG_ABI, sizeof(slot), mtu, rate, 0};
    __u32 key = stamp & 1;
    if (s->failed || stamp >> 32 != s->owner || !(__u32)stamp ||
        stamp <= s->current.stamp || (s->used & (1U << key)) ||
        mtu < 68 || rate > 1024 || (rate & (rate - 1)))
        return -1;
    if (!active(s, s->current.stamp) || (s->current.stamp && !matches(s, &s->current)))
        return fail(s);
    struct vg_slot old;
    if (get(s, SLOTS, key, &old) || memcmp(&old, &(struct vg_slot){0}, sizeof(old)) ||
        get(s, COUNTS, key, s->scratch))
        return fail(s);
    for (__u32 i = 0; i < s->cpus; i++) {
        if (memcmp(s->scratch + i, &(struct vg_stats){0}, sizeof(*s->scratch)))
            return fail(s);
        s->scratch[i].stamp = stamp;
    }
    if (put(s, COUNTS, key, s->scratch) || counters(s, stamp, 1) ||
        put(s, SLOTS, key, &slot) || !matches(s, &slot))
        return fail(s);
    s->used |= 1U << key;
    s->previous = s->current;
    return publish(s, &slot);
}

int vg_rollback(struct vg_session *s)
{
    if (s->failed || !s->previous.stamp)
        return -1;
    if (!matches(s, &s->current) || !matches(s, &s->previous) ||
        counters(s, s->previous.stamp, 0) || publish(s, &s->previous))
        return fail(s);
    s->previous = (struct vg_slot){0};
    return 0;
}

static int add(__u64 *sum, __u64 value)
{
    if (*sum > UINT64_MAX - value)
        return -1;
    *sum += value;
    return 0;
}

int vg_snapshot(struct vg_session *s, struct vg_stats *out)
{
    __u64 stamp = s->current.stamp;
    struct vg_stats total = {.stamp = stamp};
    if (s->failed || !stamp || !active(s, stamp) || !matches(s, &s->current) ||
        counters(s, stamp, 0))
        return fail(s);
    for (__u32 i = 0; i < s->cpus; i++) {
        struct vg_stats *v = s->scratch + i;
        __u64 frames = 0;
        for (int j = 0; j < VG_REASON_COUNT; j++) {
            if (add(&frames, v->reasons[j]) || add(&total.reasons[j], v->reasons[j]))
                return fail(s);
        }
        __u16 rate = s->current.sample_every;
        __u64 expected = rate ? frames / rate : 0;
        if (frames != v->frames || v->emitted > expected || v->lost != expected - v->emitted ||
            add(&total.frames, frames) || add(&total.bytes, v->bytes) ||
            add(&total.emitted, v->emitted) || add(&total.lost, v->lost))
            return fail(s);
    }
    if (!active(s, stamp))
        return fail(s);
    *out = total;
    return 0;
}

int vg_receive(void *context, void *data, size_t length)
{
    struct vg_session *s = context;
    struct vg_event event;
    if (s->failed)
        return -1;
    if (length == sizeof(event)) {
        memcpy(&event, data, length);
        if (s->current.sample_every && event.stamp == s->current.stamp &&
            event.ifindex == s->ifindex && event.abi == VG_ABI && !event.reserved &&
            event.tags <= 2 && event.reason >= VG_SHORT && event.reason < VG_REASON_COUNT) {
            if (add(&s->accepted, 1) || add(&s->reasons[event.reason], 1))
                return fail(s);
            return 0;
        }
    }
    return add(&s->rejected, 1) ? fail(s) : 0;
}
