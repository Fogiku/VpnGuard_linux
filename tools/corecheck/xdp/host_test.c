/* Unprivileged test adapter for the exact observer code. One simulated CPU. */
#include <string.h>
#include "observer.h"

__u64 vg_active;
struct vg_slot vg_slots[VG_SLOTS];
struct vg_stats vg_counts[VG_SLOTS + 1];
struct vg_event last_event;
int vg_ring, full, switch_during_lookup;

static void *lookup(void *map, const void *key)
{
    __u32 k = *(const __u32 *)key;
    if (map == &vg_active && !k)
        return &vg_active;
    if (map == &vg_slots && k < VG_SLOTS)
        return &vg_slots[k];
    if (map == &vg_counts && k <= VG_SLOTS) {
        if (switch_during_lookup && k < VG_SLOTS)
            vg_active++;
        return &vg_counts[k];
    }
    return NULL;
}

static long emit(void *ring, const void *data, __u64 size, __u64 flags)
{
    if (ring != &vg_ring || size != sizeof(last_event) || flags || full)
        return -1;
    memcpy(&last_event, data, size);
    return 0;
}

#define VG_HOST_TEST
#include "observer.bpf.c"

void reset_observer(void)
{
    vg_active = full = switch_during_lookup = 0;
    memset(vg_slots, 0, sizeof(vg_slots));
    memset(vg_counts, 0, sizeof(vg_counts));
    memset(&last_event, 0, sizeof(last_event));
}

int packet(const __u8 *data, __u32 size, __u32 ifindex)
{
    return observe(data, data + size, ifindex);
}
