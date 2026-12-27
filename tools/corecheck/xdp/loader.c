/* Compile-time observer only. No path, pin, link or attachment inputs.
 * Kernel mode uses ordinary BPF_PROG_TEST_RUN, never LIVE_FRAMES. */
#include <stdio.h>
#include <string.h>
#include <net/if.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "session.h"
#include "embedded.h"

#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "observer ABI v1 requires a little-endian host"
#endif

struct layout {
    const char *name;
    enum bpf_map_type type;
    __u32 count, key, value;
};
static const struct layout layouts[MAPS] = {
    [ACTIVE] = {"vg_active", BPF_MAP_TYPE_ARRAY, 1, 4, 8},
    [SLOTS] = {"vg_slots", BPF_MAP_TYPE_ARRAY, VG_SLOTS, 4, sizeof(struct vg_slot)},
    [COUNTS] = {"vg_counts", BPF_MAP_TYPE_PERCPU_ARRAY, VG_SLOTS + 1, 4, sizeof(struct vg_stats)},
    [RING] = {"vg_ring", BPF_MAP_TYPE_RINGBUF, VG_RING_BYTES, 0, 0}
};

struct resources {
    struct bpf_program *program;
    struct bpf_map *maps[MAPS];
};

static int inspect(struct bpf_object *obj, struct resources *r)
{
    struct bpf_program *prog;
    bpf_object__for_each_program(prog, obj) {
        if (r->program || bpf_program__type(prog) != BPF_PROG_TYPE_XDP ||
            strcmp(bpf_program__section_name(prog), "xdp") ||
            strcmp(bpf_program__name(prog), "vg_observe"))
            return -1;
        r->program = prog;
    }

    struct bpf_map *map;
    unsigned int seen = 0;
    bpf_object__for_each_map(map, obj) {
        int i;
        for (i = 0; i < MAPS; i++)
            if (!strcmp(layouts[i].name, bpf_map__name(map)))
                break;
        if (i == MAPS || r->maps[i] || bpf_map__is_internal(map) ||
            bpf_map__pin_path(map) || bpf_map__map_flags(map) ||
            bpf_map__type(map) != layouts[i].type ||
            bpf_map__max_entries(map) != layouts[i].count ||
            bpf_map__key_size(map) != layouts[i].key ||
            bpf_map__value_size(map) != layouts[i].value)
            return -1;
        r->maps[i] = map;
        seen++;
    }
    return r->program && seen == MAPS ? 0 : -1;
}

static int verify_maps(const struct resources *r)
{
    for (int i = 0; i < MAPS; i++) {
        struct bpf_map_info info = {0};
        __u32 length = sizeof(info);
        if (bpf_map_get_info_by_fd(bpf_map__fd(r->maps[i]), &info, &length) ||
            !info.id || info.map_flags || info.type != layouts[i].type ||
            info.max_entries != layouts[i].count || info.key_size != layouts[i].key ||
            info.value_size != layouts[i].value)
            return -1;
    }
    return 0;
}

static int read_map(void *ctx, enum vg_map map, __u32 key, void *out)
{
    struct resources *r = ctx;
    return bpf_map_lookup_elem(bpf_map__fd(r->maps[map]), &key, out);
}

static int write_map(void *ctx, enum vg_map map, __u32 key, const void *value)
{
    struct resources *r = ctx;
    return bpf_map_update_elem(bpf_map__fd(r->maps[map]), &key, value, BPF_ANY);
}

/* Documentation addresses. Valid IPv4 header, UDP length 8, Ethernet padding.
 * Default ingress for the kernel XDP test fixture is the namespace loopback. */
static int test_packet(int fd, struct vg_session *s, struct ring_buffer *ring,
                       __u64 expected_prior, unsigned int repeat, struct vg_stats *total)
{
    const unsigned char packet[64] = {
        [12] = 8, 0, 0x45, 0, 0, 28, 0, 0, 0x40, 0, 64, 17, 0x4e, 0x9b,
        192, 0, 2, 1, 198, 51, 100, 1, 0x12, 0x34, 0x56, 0x78, 0, 8
    };
    unsigned char output[128];
    struct bpf_test_run_opts opts = {
        .sz = sizeof(opts), .data_in = packet, .data_size_in = sizeof(packet),
        .data_out = output, .data_size_out = sizeof(output), .repeat = repeat
    };
    __u64 previous = s->accepted;
    struct vg_stats before;
    if (vg_snapshot(s, &before) || before.frames != expected_prior ||
        bpf_prog_test_run_opts(fd, &opts) || opts.retval != XDP_PASS ||
        opts.data_size_out != sizeof(packet) || memcmp(output, packet, sizeof(packet)) ||
        ring_buffer__consume(ring) < 0 || s->rejected ||
        s->reasons[VG_UDP4] != s->accepted || vg_snapshot(s, total) ||
        total->frames != before.frames + repeat || total->reasons[VG_UDP4] != total->frames ||
        total->bytes != total->frames * sizeof(packet) || previous == s->accepted ||
        total->emitted != before.emitted + (s->accepted - previous))
        return -1;
    return repeat == 1 ? (total->lost == before.lost ? 0 : -1)
                       : (total->lost > before.lost ? 0 : -1);
}

static int selftest(struct bpf_object *obj, struct resources *r)
{
    unsigned int device = if_nametoindex("lo");
    int cpus = libbpf_num_possible_cpus();
    if (!device || cpus <= 0 || cpus > 4096 || bpf_object__load(obj) || verify_maps(r))
        return -1;
    struct vg_session s;
    struct vg_io io = {r, read_map, write_map};
    if (vg_start(&s, io, cpus, 1, device))
        return -1;
    struct ring_buffer *ring = ring_buffer__new(bpf_map__fd(r->maps[RING]), vg_receive, &s, NULL);
    int status = -1;
    if (ring) {
        int fd = bpf_program__fd(r->program);
        __u64 first = (1ULL << 32) + 1;
        struct vg_stats total;
        /* Deliberately pause consumption for a burst larger than the ring.
         * All packets must still pass, losses must balance emitted events. */
        const unsigned int burst = VG_RING_BYTES / sizeof(struct vg_event) + 1;
        if (!vg_stage(&s, first, 1500, 1) && !test_packet(fd, &s, ring, 0, 1, &total) &&
            !vg_stage(&s, first + 1, 1280, 1) && !test_packet(fd, &s, ring, 0, 1, &total) &&
            !vg_rollback(&s) && !test_packet(fd, &s, ring, 1, 1, &total) &&
            !test_packet(fd, &s, ring, 2, burst, &total) &&
            s.accepted + total.lost == 3 + burst) {
            printf("{\"kernelSelftest\":true,\"possibleCPUs\":%d,\"frames\":%u,"
                   "\"events\":%llu,\"lost\":%llu,\"rollback\":true,\"attached\":false}\n",
                   cpus, 3 + burst, s.accepted, total.lost);
            status = 0;
        }
        ring_buffer__free(ring);
    }
    vg_stop(&s);
    return status;
}

int main(int argc, char **argv)
{
    if (argc != 2 || (strcmp(argv[1], "--inspect") && strcmp(argv[1], "--kernel-selftest"))) {
        fputs("expected --inspect or --kernel-selftest\n", stderr);
        return 2;
    }
    struct resources r = {0};
    struct bpf_object *obj = bpf_object__open_mem(embedded, sizeof(embedded), NULL);
    if (!obj)
        return 1;
    int result = inspect(obj, &r);
    if (!result) {
        if (!strcmp(argv[1], "--kernel-selftest"))
            result = selftest(obj, &r);
        else
            puts("{\"abi\":1,\"maps\":4,\"program\":\"vg_observe\","
                 "\"kernelSelftest\":false,\"attached\":false}");
    }
    bpf_object__close(obj);
    if (result)
        fputs("observer probe failed; retain Linux processing\n", stderr);
    return result ? 1 : 0;
}
