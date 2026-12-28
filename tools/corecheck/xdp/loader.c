/* Compile-time observer only. No path, pin, link or attachment inputs.
 * Kernel mode uses ordinary BPF_PROG_TEST_RUN, never LIVE_FRAMES. */
#include <stdio.h>
#include <string.h>
#include <net/if.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "matrix.h"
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

struct kernel {
    int fd;
    struct ring_buffer *ring;
};

static int run(void *adapter, const __u8 *packet, __u32 length,
               unsigned int repeat, __u8 *output, __u32 *size)
{
    struct kernel *k = adapter;
    struct bpf_test_run_opts opts = {
        .sz = sizeof(opts), .data_in = packet, .data_size_in = length,
        .data_out = output, .data_size_out = *size, .repeat = repeat
    };
    if (bpf_prog_test_run_opts(k->fd, &opts) || ring_buffer__consume(k->ring) < 0)
        return -1;
    *size = opts.data_size_out;
    return opts.retval;
}

typedef int (*trial_fn)(struct vg_trial *);

static int full_matrix(struct vg_trial *trial)
{
    int status = vg_matrix(trial);
    if (!status)
        printf("{\"kernelSelftest\":true,\"possibleCPUs\":%u,\"frames\":%llu,"
               "\"events\":%llu,\"lost\":%llu,\"fallback\":2,\"cases\":%u,"
               "\"rollback\":true,\"recovered\":true,\"attached\":false}\n",
               trial->session->cpus, trial->frames, trial->session->accepted, trial->lost, trial->cases);
    else
        fprintf(stderr, "probe failed during %s at case %u\n", trial->phase, trial->index);
    return status;
}

static int selftest(struct bpf_object *obj, struct resources *r, trial_fn scenario)
{
    unsigned int device = if_nametoindex("lo");
    int cpus = libbpf_num_possible_cpus();
    if (!device || cpus <= 0 || cpus > 4096)
        return -1;
    if (bpf_object__load(obj)) {
        fputs("kernel load failed, inspect libbpf log and VM permissions\n", stderr);
        return -1;
    }
    if (verify_maps(r)) {
        fputs("private kernel maps failed validation\n", stderr);
        return -1;
    }
    struct vg_session s;
    struct vg_io io = {r, read_map, write_map};
    if (vg_start(&s, io, cpus, 1, device))
        return -1;
    struct kernel k = {.fd = bpf_program__fd(r->program)};
    struct vg_trial trial = {.session = &s, .adapter = &k, .run = run};
    k.ring = ring_buffer__new(bpf_map__fd(r->maps[RING]), vg_check_event, &trial, NULL);
    int status = -1;
    if (k.ring) {
        status = scenario(&trial);
        ring_buffer__free(k.ring);
    }
    vg_stop(&s);
    return status;
}

static int probe(trial_fn scenario)
{
    struct resources r = {0};
    struct bpf_object *obj = bpf_object__open_mem(embedded, sizeof(embedded), NULL);
    if (!obj)
        return 1;
    int result = inspect(obj, &r);
    if (!result) {
        if (scenario)
            result = selftest(obj, &r, scenario);
        else
            puts("{\"abi\":1,\"maps\":4,\"program\":\"vg_observe\","
                 "\"kernelSelftest\":false,\"attached\":false}");
    }
    bpf_object__close(obj);
    if (result)
        fputs("observer probe failed; retain Linux processing\n", stderr);
    return result ? 1 : 0;
}

int main(int argc, char **argv)
{
    if (argc != 2 || (strcmp(argv[1], "--inspect") && strcmp(argv[1], "--kernel-selftest"))) {
        fputs("expected --inspect or --kernel-selftest\n", stderr);
        return 2;
    }
    if (!strcmp(argv[1], "--inspect"))
        return probe(NULL);
    int status = probe(full_matrix);
#ifdef VG_TCG_GUEST
    extern int vg_guest_sample(struct vg_trial *);
    if (!status)
        status = probe(vg_guest_sample);
#endif
    return status;
}
