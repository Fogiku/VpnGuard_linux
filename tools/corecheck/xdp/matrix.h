#ifndef VG_MATRIX_H
#define VG_MATRIX_H
#include "session.h"

/* Each adapter returns the action and the exact output of the last run,
 * draining its event queue only after the entire batch has completed. */
struct vg_trial {
    struct vg_session *session;
    struct vg_event expected;
    void *adapter;
    int (*run)(void *, const __u8 *, __u32, unsigned int, __u8 *, __u32 *);
    __u64 frames, lost;
    unsigned int cases, index;
    const char *phase;
};
int vg_check_event(void *, void *, size_t);
int vg_matrix(struct vg_trial *);
#endif
