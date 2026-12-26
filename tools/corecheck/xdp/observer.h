/* VpnGuard isolated XDP observer, little-endian v1 host ABI. No pin paths. */
#ifndef VG_OBSERVER_H
#define VG_OBSERVER_H

#include <linux/bpf.h>

#define VG_ABI 1
#define VG_SLOTS 2
#define VG_OTHER_CPU_KEY 2
#define VG_RING_BYTES 65536

/* Numeric order is part of the ABI. A match describes a header, never
 * permission to forward, an application identity, or a validated L4 sum. */
enum vg_reason {
    VG_NO_SLOT, VG_STALE, VG_ABI_MISMATCH, VG_WRONG_DEVICE, VG_BAD_CONFIG,
    VG_SHORT, VG_NON_IP, VG_VLAN_LIMIT, VG_BAD_IP, VG_OPTIONS, VG_FRAGMENT,
    VG_HOP, VG_CHECKSUM, VG_MTU, VG_OTHER_L4, VG_BAD_L4,
    VG_TCP4, VG_UDP4, VG_TCP6, VG_UDP6, VG_REASON_COUNT
};

/* stamp = (nonzero owner << 32) | nonzero generation. Stage the inactive
 * parity slot and its per-CPU counters before publishing a single stamp.
 * Rollback selects the intact previous stamp. Do not reuse a retired slot
 * until its readers have quiesced. This is a protocol, not an attach grant. */
struct vg_slot {
    __u64 stamp;
    __u32 ifindex;
    __u16 abi;
    __u16 size;
    __u16 mtu;
    __u16 sample_every; /* 0 disables events, otherwise 1,2,...,1024 powers of two */
    __u32 reserved;
};

struct vg_stats {
    __u64 stamp;
    __u64 frames, bytes;
    __u64 emitted, lost;
    __u64 reasons[VG_REASON_COUNT];
};

/* Deliberately omit packet payload, addresses, ports and identifiers of
 * clients. The consumer must discard events of an unexpected epoch or ABI. */
struct vg_event {
    __u64 stamp;
    __u32 ifindex, frame_bytes, reason;
    __u16 abi;
    __u8 tags, reserved;
};

_Static_assert(sizeof(struct vg_slot) == 24, "slot ABI");
_Static_assert(sizeof(struct vg_stats) == 200, "counter ABI");
_Static_assert(sizeof(struct vg_event) == 24, "event ABI");

#endif
