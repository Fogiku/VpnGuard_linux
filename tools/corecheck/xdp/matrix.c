/* Identical pass-through, map and event assertions for the private kernel
 * fixture and the unprivileged native model. No real traffic. */
#include <string.h>
#include "matrix.h"

struct fixture {
    __u32 length;
    __u8 tags;
    enum vg_reason reason[2];
    __u8 data[1600];
};
#include <corpus.h>
#define CASES (sizeof(corpus) / sizeof(*corpus))

int vg_check_event(void *context, void *data, size_t length)
{
    struct vg_trial *t = context;
    if (!t->expected.stamp || length != sizeof(t->expected) ||
        memcmp(&t->expected, data, length))
        return -1;
    return vg_receive(t->session, data, length);
}

static int unchanged(struct vg_trial *t, const struct fixture *f, unsigned int repeat)
{
    __u8 output[2048];
    __u32 size = sizeof(output);
    if (t->run(t->adapter, f->data, f->length, repeat, output, &size) != XDP_PASS ||
        size != f->length || memcmp(output, f->data, size))
        return -1;
    t->frames += repeat;
    return 0;
}

/* Before publication and after withdrawal the dedicated fallback key must
 * account for every frame, on exactly one CPU per invocation, without events. */
static int fallback_check(struct vg_trial *t, unsigned int expected)
{
    struct vg_session *s = t->session;
    const struct fixture *f = &corpus[0];
    struct vg_io io = s->io;
    __u64 active, total = 0;
    t->expected = (struct vg_event){0};
    if (io.get(io.context, ACTIVE, 0, &active) || active || unchanged(t, f, 1) ||
        io.get(io.context, COUNTS, VG_OTHER_CPU_KEY, s->scratch))
        return -1;
    for (__u32 i = 0; i < s->cpus; i++) {
        struct vg_stats *v = s->scratch + i;
        if (v->frames > expected)
            return -1;
        struct vg_stats wanted = {.frames = v->frames, .bytes = v->frames * f->length,
                                  .reasons = {[VG_NO_SLOT] = v->frames}};
        if (memcmp(v, &wanted, sizeof(wanted)))
            return -1;
        total += v->frames;
    }
    return total == expected ? 0 : -1;
}

static int check(struct vg_trial *t, const struct fixture *f, int generation,
                 struct vg_stats *expected, unsigned int repeat)
{
    struct vg_session *s = t->session;
    __u64 previous = s->accepted;
    enum vg_reason reason = f->reason[generation];
    t->expected = (struct vg_event){expected->stamp, s->ifindex, f->length, reason,
                                    VG_ABI, f->tags, 0};
    struct vg_stats actual;
    if (unchanged(t, f, repeat) || vg_snapshot(s, &actual) || s->rejected)
        return -1;
    __u64 events = s->accepted - previous;
    if (!events || (repeat == 1 ? events != 1 : events >= repeat))
        return -1;
    expected->frames += repeat;
    expected->bytes += f->length * repeat;
    expected->reasons[reason] += repeat;
    expected->emitted += events;
    expected->lost += repeat - events;
    t->lost += repeat - events;
    return memcmp(expected, &actual, sizeof(actual)) ? -1 : 0;
}

int vg_matrix(struct vg_trial *t)
{
    struct vg_session *s = t->session;
    const __u64 first = ((__u64)s->owner << 32) + 1;
    struct vg_stats generations[2] = {{.stamp = first}, {.stamp = first+1}};
    t->phase = "inactive";
    if (fallback_check(t, 1))
        return -1;
    t->cases = CASES;
    for (int pass = 0; pass < 3; pass++) {
        t->phase = pass == 2 ? "rollback" : pass ? "second" : "first";
        t->index = 0;
        int g = pass & 1;
        if (pass == 2 ? vg_rollback(s) : vg_stage(s, first + g, g ? 1280 : 1500, 1))
            return -1;
        for (unsigned int i = 0; i < CASES; i++) {
            t->index = i + 1;
            if (check(t, &corpus[i], g, &generations[g], 1))
                return -1;
        }
    }

    /* Saturate the ring, drain, then require a fresh event. Withdraw the
     * active stamp and prove the ordinary XDP_PASS path remains intact. */
    const unsigned int burst = VG_RING_BYTES / sizeof(struct vg_event) + 1;
    __u64 zero = 0;
    t->index = 1;
    t->phase = "ring-saturation";
    if (check(t, &corpus[0], 0, &generations[0], burst))
        return -1;
    t->phase = "consumer-resumed";
    if (check(t, &corpus[0], 0, &generations[0], 1))
        return -1;
    t->phase = "withdrawal";
    if (s->io.put(s->io.context, ACTIVE, 0, &zero) || fallback_check(t, 2) ||
        s->accepted + t->lost + 2 != t->frames)
        return -1;
    return 0;
}
