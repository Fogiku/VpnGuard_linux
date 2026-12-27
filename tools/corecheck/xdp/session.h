/* Private, synchronous observer test session. No pins, map sharing or attach. */
#ifndef VG_SESSION_H
#define VG_SESSION_H

#include <stddef.h>
#include "observer.h"

enum vg_map { ACTIVE, SLOTS, COUNTS, RING, MAPS };
struct vg_io {
    void *context;
    int (*get)(void *, enum vg_map, __u32, void *);
    int (*put)(void *, enum vg_map, __u32, const void *);
};

struct vg_session {
    struct vg_io io;
    struct vg_slot current, previous;
    struct vg_stats *scratch;
    __u32 cpus, owner, ifindex;
    __u64 accepted, rejected, reasons[VG_REASON_COUNT];
    unsigned int used;
    int failed;
};

int vg_start(struct vg_session *, struct vg_io, int, __u32, __u32);
void vg_stop(struct vg_session *);
int vg_stage(struct vg_session *, __u64, __u16, __u16);
int vg_rollback(struct vg_session *);
int vg_snapshot(struct vg_session *, struct vg_stats *);
int vg_receive(void *, void *, size_t);

#endif
