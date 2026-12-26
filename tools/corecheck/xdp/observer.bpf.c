/* Metadata only. All paths return XDP_PASS to the normal Linux stack, which
 * still owns classification, filtering, routing, TTL, checksums and NAT.
 * This object has no redirect, transmit, packet write or loader. */
#include "observer.h"

#define INLINE static __inline__ __attribute__((always_inline))
#define SEC(name) __attribute__((section(name), used))

#ifndef VG_HOST_TEST
#define ARRAY(name, kind, count, value_type) \
    struct { int (*type)[kind]; int (*max_entries)[count]; \
             __u32 *key; value_type *value; } name SEC(".maps")

ARRAY(vg_active, BPF_MAP_TYPE_ARRAY, 1, __u64);
ARRAY(vg_slots, BPF_MAP_TYPE_ARRAY, VG_SLOTS, struct vg_slot);
ARRAY(vg_counts, BPF_MAP_TYPE_PERCPU_ARRAY, VG_SLOTS + 1, struct vg_stats);
struct {
    int (*type)[BPF_MAP_TYPE_RINGBUF];
    int (*max_entries)[VG_RING_BYTES];
} vg_ring SEC(".maps");

static void *(*const lookup)(void *, const void *) = (void *)BPF_FUNC_map_lookup_elem;
static long (*const emit)(void *, const void *, __u64, __u64) = (void *)BPF_FUNC_ringbuf_output;
#define SHORT(p, n) ((p) + (n) > end)
#else
/* The native test adapter provides map and ring helpers. Pointer subtraction
 * also keeps truncation tests within the C object's bounds. */
#define SHORT(p, n) ((__u64)(end - (p)) < (n))
#endif

INLINE __u16 be16(const __u8 *p)
{
    return ((__u16)p[0] << 8) | p[1];
}

INLINE int vlan(__u16 type)
{
    return type == 0x8100 || type == 0x88a8;
}

INLINE int ipv4_sum_ok(const __u8 *p)
{
    __u32 sum = 0;
#ifdef __clang__
#pragma clang loop unroll(full)
#endif
    for (int i = 0; i < 20; i += 2)
        sum += be16(p + i);
    sum = (sum & 0xffff) + (sum >> 16);
    return ((sum & 0xffff) + (sum >> 16)) == 0xffff;
}

INLINE enum vg_reason classify(const __u8 *p, const __u8 *end,
                               __u16 mtu, __u8 *tags)
{
    if (SHORT(p, 14))
        return VG_SHORT;
    __u16 type = be16(p + 12);
    p += 14;
#ifdef __clang__
#pragma clang loop unroll(full)
#endif
    for (int i = 0; i < 2; i++) {
        if (!vlan(type))
            break;
        if (SHORT(p, 4))
            return VG_SHORT;
        type = be16(p + 2);
        p += 4;
        (*tags)++;
    }
    if (vlan(type))
        return VG_VLAN_LIMIT;

    __u8 proto;
    __u32 payload;
    if (type == 0x0800) {
        if (SHORT(p, 20))
            return VG_SHORT;
        __u32 total = be16(p + 2);
        __u32 hlen = (p[0] & 15) * 4;
        if ((p[0] >> 4) != 4 || hlen < 20 || total < hlen)
            return VG_BAD_IP;
        if (SHORT(p, total))
            return VG_SHORT;
        if (total > mtu)
            return VG_MTU;
        if (hlen != 20)
            return VG_OPTIONS;
        if (!ipv4_sum_ok(p))
            return VG_CHECKSUM;
        __u16 frag = be16(p + 6);
        if (frag & 0x8000)
            return VG_BAD_IP;
        if (frag & 0x3fff)
            return VG_FRAGMENT;
        if (p[8] <= 1)
            return VG_HOP;
        proto = p[9];
        payload = total - 20;
        p += 20;
    } else if (type == 0x86dd) {
        if (SHORT(p, 40))
            return VG_SHORT;
        if ((p[0] >> 4) != 6)
            return VG_BAD_IP;
        payload = be16(p + 4);
        if (!payload)
            return VG_OPTIONS; /* includes possible jumbograms */
        if (SHORT(p, payload + 40))
            return VG_SHORT;
        if (payload + 40 > mtu)
            return VG_MTU;
        if (p[7] <= 1)
            return VG_HOP;
        proto = p[6];
        if (proto == 44)
            return VG_FRAGMENT;
        if (proto == 0 || proto == 43 || proto == 60 || proto == 51 || proto == 50)
            return VG_OPTIONS;
        p += 40;
    } else {
        return VG_NON_IP;
    }

    /* Both the IP declaration and physical frame must contain the header.
     * Ethernet padding is never counted towards the requested payload. */
    if (proto == 6) {
        if (payload < 20 || SHORT(p, 20))
            return VG_BAD_L4;
        __u32 size = (p[12] >> 4) * 4;
        if (size < 20 || size > payload)
            return VG_BAD_L4;
        return type == 0x0800 ? VG_TCP4 : VG_TCP6;
    }
    if (proto == 17) {
        if (payload < 8 || SHORT(p, 8) || be16(p + 4) != payload)
            return VG_BAD_L4;
        if (type == 0x86dd && !be16(p + 6))
            return VG_CHECKSUM;
        return type == 0x0800 ? VG_UDP4 : VG_UDP6;
    }
    return VG_OTHER_L4;
}

INLINE void account(struct vg_stats *stats, __u32 bytes, enum vg_reason reason)
{
    if (!stats || (__u32)reason >= VG_REASON_COUNT)
        return;
    stats->frames++;
    stats->bytes += bytes;
    stats->reasons[reason]++;
}

INLINE int fallback(__u32 bytes, enum vg_reason reason)
{
    __u32 key = VG_OTHER_CPU_KEY;
    account(lookup(&vg_counts, &key), bytes, reason);
    return XDP_PASS;
}

INLINE int observe(const __u8 *data, const __u8 *end, __u32 ifindex)
{
    __u32 bytes = end - data, zero = 0;
    const volatile __u64 *active = lookup(&vg_active, &zero);
    if (!active)
        return fallback(bytes, VG_NO_SLOT);
    __u64 stamp = *active;
    if (!(__u32)stamp || !(stamp >> 32))
        return fallback(bytes, VG_NO_SLOT);

    __u32 key = stamp & 1;
    const volatile struct vg_slot *slot = lookup(&vg_slots, &key);
    struct vg_stats *stats = lookup(&vg_counts, &key);
    if (!slot || !stats || slot->stamp != stamp || stats->stamp != stamp)
        return fallback(bytes, VG_STALE);
    if (slot->abi != VG_ABI || slot->size != sizeof(*slot) || slot->reserved)
        return fallback(bytes, VG_ABI_MISMATCH);
    if (!ifindex || slot->ifindex != ifindex)
        return fallback(bytes, VG_WRONG_DEVICE);
    __u16 mtu = slot->mtu;
    __u16 rate = slot->sample_every;
    if (mtu < 68 || rate > 1024 || (rate & (rate - 1)))
        return fallback(bytes, VG_BAD_CONFIG);

    __u8 tags = 0;
    enum vg_reason reason = classify(data, end, mtu, &tags);
    if (*active != stamp || slot->stamp != stamp)
        return fallback(bytes, VG_STALE);
    account(stats, bytes, reason);
    if (rate && !(stats->frames & (rate - 1))) {
        struct vg_event event = {stamp, ifindex, bytes, reason, VG_ABI, tags, 0};
        if (emit(&vg_ring, &event, sizeof(event), 0))
            stats->lost++;
        else
            stats->emitted++;
    }
    return XDP_PASS;
}

#ifndef VG_HOST_TEST
SEC("xdp")
int vg_observe(struct xdp_md *ctx)
{
    return observe((const void *)(long)ctx->data,
                   (const void *)(long)ctx->data_end, ctx->ingress_ifindex);
}

char vg_license[] SEC("license") = "GPL";
#endif
