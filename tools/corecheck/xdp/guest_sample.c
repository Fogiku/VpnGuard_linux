/* QEMU-only exercise of the actual per-CPU array and rate transition.
 * The guest has exactly two CPUs. Do not change host process affinity. */
#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include "matrix.h"

static int batch(struct vg_trial *t, unsigned int cpu, unsigned int n,
                 struct vg_stats expected[2])
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (sched_setaffinity(0, sizeof(set), &set) || sched_getcpu() != (int)cpu)
        return -1;

    const __u8 packet[64] = {[12] = 8, 6}; /* ARP exercises Linux pass-through */
    __u8 output[128];
    __u32 size = sizeof(output);
    struct vg_session *s = t->session;
    struct vg_stats *v = &expected[cpu];
    const unsigned int rate = s->current.sample_every;
    const __u64 stamp = s->current.stamp;
    t->expected = (struct vg_event){stamp, s->ifindex, sizeof(packet), VG_NON_IP,
                                    VG_ABI, 0, 0};
    __u64 before = s->accepted;
    __u64 events = rate ? (v->frames + n) / rate - v->frames / rate : 0;
    if (t->run(t->adapter, packet, sizeof(packet), n, output, &size) != XDP_PASS ||
        size != sizeof(packet) || memcmp(output, packet, size) ||
        s->rejected || s->accepted != before + events)
        return -1;
    t->frames += n;
    v->frames += n;
    v->bytes += n * sizeof(packet);
    v->reasons[VG_NON_IP] += n;
    v->emitted += events;
    struct vg_stats totals;
    /* vg_snapshot validates every CPU slot and leaves that read in scratch. */
    if (vg_snapshot(s, &totals) || totals.lost ||
        memcmp(s->scratch, expected, 2 * sizeof(*expected)))
        return -1;
    return 0;
}

int vg_guest_sample(struct vg_trial *t)
{
    struct vg_session *s = t->session;
    const __u64 first = ((__u64)s->owner << 32) + 1;
    struct vg_stats a[2] = {{.stamp = first}, {.stamp = first}};
    struct vg_stats b[2] = {{.stamp = first+1}, {.stamp = first+1}};
    if (s->cpus != 2 || vg_stage(s, first, 1500, 4) ||
        batch(t, 0, 3, a) || batch(t, 1, 3, a) ||
        batch(t, 0, 1, a) || batch(t, 1, 1, a) ||
        vg_stage(s, first+1, 1500, 0) ||
        batch(t, 0, 5, b) || batch(t, 1, 7, b) ||
        vg_rollback(s) || batch(t, 1, 4, a) || batch(t, 0, 4, a))
        return -1;
    printf("VG_SAMPLING %llu %llu %llu %llu\n", t->frames, s->accepted,
           a[0].frames + b[0].frames, a[1].frames + b[1].frames);
    return 0;
}
