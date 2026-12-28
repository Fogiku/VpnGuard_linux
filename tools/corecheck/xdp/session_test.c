/* Exercise the loader transitions with the production observer running
 * on a native double. The second CPU is populated independently. */
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "matrix.h"
#include "host_test.c"

#define OWNER 7
#define DEVICE 9
#define FIRST ((7ULL << 32) + 1)

struct model {
    struct vg_stats other[VG_SLOTS + 1];
    unsigned int puts;
    int fail, corrupt;
};

static int read_map(void *context, enum vg_map map, __u32 key, void *out)
{
    struct model *m = context;
    if (map == ACTIVE && key == 0) {
        memcpy(out, &vg_active, sizeof(vg_active));
    } else if (map == SLOTS && key < VG_SLOTS) {
        memcpy(out, &vg_slots[key], sizeof(*vg_slots));
    } else if (map == COUNTS && key <= VG_OTHER_CPU_KEY) {
        struct vg_stats *v = out;
        v[0] = vg_counts[key];
        v[1] = m->other[key];
    } else {
        return -1;
    }
    return 0;
}

static int write_map(void *context, enum vg_map map, __u32 key, const void *value)
{
    struct model *m = context;
    m->puts++;
    if (m->fail == (int)map)
        return -1;
    int bad = m->corrupt == (int)map;
    if (map == ACTIVE && key == 0) {
        memcpy(&vg_active, value, sizeof(vg_active));
        if (bad)
            vg_active++;
    } else if (map == SLOTS && key < VG_SLOTS) {
        memcpy(&vg_slots[key], value, sizeof(*vg_slots));
        vg_slots[key].abi += bad;
    } else if (map == COUNTS && key < VG_SLOTS) {
        const struct vg_stats *v = value;
        vg_counts[key] = v[0];
        m->other[key] = v[1];
        m->other[key].stamp += bad;
    } else {
        return -1;
    }
    return 0;
}

static void test_lifecycle(struct vg_session *s, struct model *m)
{
    struct vg_stats total;
    __u8 buf[64] = {[12] = 8, 6};
    assert(vg_stage(s, FIRST + (1ULL << 32), 1500, 1));
    assert(vg_stage(s, FIRST - 1, 1500, 1));
    assert(vg_stage(s, FIRST, 1500, 3));
    assert(vg_stage(s, FIRST, 67, 1));
    assert(m->puts == 0 && !s->failed);
    assert(!vg_stage(s, FIRST, 1500, 1));
    assert(vg_stage(s, FIRST, 1500, 1));
    assert(vg_stage(s, FIRST + 2, 1500, 1));
    assert(vg_rollback(s));
    assert(packet(buf, sizeof(buf), DEVICE) == XDP_PASS);
    struct vg_event previous = last_event;
    assert(!vg_receive(s, &last_event, sizeof(last_event)));
    m->other[1].frames = m->other[1].lost = m->other[1].reasons[VG_UDP6] = 2;
    m->other[1].bytes = 144;
    assert(!vg_snapshot(s, &total));
    assert(total.frames == 3 && total.reasons[VG_UDP6] == 2 && total.bytes == 208);
    assert(total.emitted == 1 && total.lost == 2);
    assert(!vg_stage(s, FIRST + 1, 1280, 2));
    assert(!vg_receive(s, &previous, sizeof(previous)));
    assert(packet(buf, sizeof(buf), DEVICE) == XDP_PASS);
    assert(packet(buf, sizeof(buf), DEVICE) == XDP_PASS);
    assert(!vg_receive(s, &last_event, sizeof(last_event)));
    assert(!vg_snapshot(s, &total) && total.frames == 2 && total.emitted == 1);
    assert(!vg_rollback(s));
    assert(vg_rollback(s));
    assert(!vg_snapshot(s, &total) && total.frames == 3 && total.stamp == FIRST);
    assert(vg_stage(s, FIRST + 1, 1500, 1));
    assert(!vg_receive(s, &previous, sizeof(previous)-1));
    struct vg_event bad = previous;
    bad.abi++;
    assert(!vg_receive(s, &bad, sizeof(bad)));
    bad = previous;
    bad.ifindex++;
    assert(!vg_receive(s, &bad, sizeof(bad)));
    bad = previous;
    bad.reason = VG_REASON_COUNT;
    assert(!vg_receive(s, &bad, sizeof(bad)));
    assert(s->accepted == 2 && s->reasons[VG_NON_IP] == 2 && s->rejected == 5);
    full = 1;
    for (int i = 0; i < 3000; i++)
        assert(packet(buf, sizeof(buf), DEVICE) == XDP_PASS);
    assert(!vg_snapshot(s, &total) && total.frames == 3003 &&
           total.lost == 3002 && total.emitted == 1);
    m->other[1].bytes = UINT64_MAX;
    assert(vg_snapshot(s, &total) && s->failed);
}

enum fault { OK, MUTATION, ACTION, EVENT, FALLBACK, NO_LOSS, STUCK, WITHDRAWAL };

struct simulator {
    struct vg_trial *trial;
    enum fault fault;
};

/* Mock 64 KiB ring records (8-byte header and 24-byte payload). Counter
 * snapshots and event checks use the very same matrix as the VM probe. */
static int simulate(void *adapter, const __u8 *data, __u32 length,
                    unsigned int repeat, __u8 *output, __u32 *size)
{
    struct simulator *sim = adapter;
    struct vg_trial *t = sim->trial;
    assert(*size >= length);
    *size = length;
    memcpy(output, data, length);
    int action = -1;
    for (unsigned int i = 0; i < repeat; i++) {
        full = (i >= VG_RING_BYTES / (8 + sizeof(last_event)) - 1 && sim->fault != NO_LOSS)
            || (t->lost && sim->fault == STUCK);
        last_event = (struct vg_event){0};
        action = packet(output, length, DEVICE);
        if (last_event.stamp) {
            if (sim->fault == EVENT)
                last_event.frame_bytes++;
            if (vg_check_event(t, &last_event, sizeof(last_event)))
                return -1;
        }
    }
    if (sim->fault == MUTATION)
        output[0]++;
    if (sim->fault == FALLBACK || (sim->fault == WITHDRAWAL && t->lost))
        vg_counts[VG_OTHER_CPU_KEY].bytes++;
    return sim->fault == ACTION ? XDP_DROP : action;
}

static void test_matrix(void)
{
    for (enum fault f = OK; f <= WITHDRAWAL; f++) {
        reset_observer();
        struct model m = {.fail = -1, .corrupt = -1};
        struct vg_io io = {&m, read_map, write_map};
        struct vg_session s;
        assert(!vg_start(&s, io, 2, OWNER, DEVICE));
        struct vg_trial t = {.session = &s, .run = simulate};
        struct simulator sim = {&t, f};
        t.adapter = &sim;
        assert((vg_matrix(&t) == 0) == (f == OK));
        if (f == OK) {
            assert(t.cases == 31 && t.frames == 2827 && t.lost == 684);
            assert(s.accepted == 2141 && !vg_active);
        }
        vg_stop(&s);
    }
    reset_observer();
}

int main(void)
{
    test_matrix();
    struct model m = {.fail = -1, .corrupt = -1};
    struct vg_io io = {&m, read_map, write_map};
    struct vg_session s;
    assert(vg_start(&s, io, 0, OWNER, DEVICE));
    assert(vg_start(&s, io, 4097, OWNER, DEVICE));
    assert(vg_start(&s, io, 2, 0, DEVICE));
    vg_active = FIRST;
    assert(vg_start(&s, io, 2, OWNER, DEVICE));
    reset_observer();
    assert(!vg_start(&s, io, 2, OWNER, DEVICE));
    test_lifecycle(&s, &m);
    vg_stop(&s);
    for (int i = 0; i < 6; i++) {
        reset_observer();
        m = (struct model){.fail = -1, .corrupt = -1};
        assert(!vg_start(&s, io, 2, OWNER, DEVICE));
        assert(!vg_stage(&s, FIRST, 1500, 1));
        if (i < 3)
            m.fail = i;
        else
            m.corrupt = i - 3;
        assert(vg_stage(&s, FIRST+1, 1280, 1) && s.failed);
        if (m.corrupt != ACTIVE)
            assert(vg_active == FIRST);
        unsigned int before = m.puts;
        assert(vg_rollback(&s) && vg_stage(&s, FIRST+1, 1280, 1));
        assert(m.puts == before);
        vg_stop(&s);
    }
    for (int i = 0; i < 3; i++) {
        reset_observer();
        m = (struct model){.fail = -1, .corrupt = -1};
        assert(!vg_start(&s, io, 2, OWNER, DEVICE));
        assert(!vg_stage(&s, FIRST, 1500, 1));
        assert(!vg_stage(&s, FIRST + 1, 1500, 1));
        if (i == 0)
            vg_active++;
        if (i == 1)
            vg_slots[1].reserved++;
        if (i == 2)
            m.other[1].stamp++;
        unsigned int before = m.puts;
        assert(vg_rollback(&s) && s.failed && m.puts == before);
        vg_stop(&s);
    }
    return 0;
}
