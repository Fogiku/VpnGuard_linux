"""Run the embedded private XDP test in a disposable offline QEMU TCG guest."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from statistics import median
import subprocess
import tempfile

if __package__:
    from . import loader
else:
    import loader


def archive(files):
    """Linux initramfs in newc format. No host paths or shell in the guest."""
    data = bytearray()

    def add(name, mode, body=b"", major=0, minor=0):
        name = name.encode("ascii") + b"\0"
        values = (len(data)+1, mode, 0, 0, 1, 0, len(body), 0, 0,
                  major, minor, len(name), 0)
        data.extend(b"070701" + b"".join(b"%08x" % v for v in values))
        for blob in (name, body):
            data.extend(blob)
            data.extend(bytes(-len(data) % 4))

    dirs = {"proc", "sys", "dev"}
    for name in files:
        if not re.fullmatch(r"[a-zA-Z0-9._+/-]+", name) or any(
                p in ("", ".", "..") for p in name.split("/")):
            raise ValueError("unsafe initramfs name")
        dirs.update(str(p) for p in Path(name).parents if str(p) != ".")
    for d in sorted(dirs):
        add(d, stat.S_IFDIR | 0o755)
    add("dev/console", stat.S_IFCHR | 0o600, major=5, minor=1)
    for name, body in sorted(files.items()):
        add(name, stat.S_IFREG | 0o555, body)
    add("TRAILER!!!", 0)
    return bytes(data)


def prepare(root):
    probe, init = root / "probe", root / "init"
    loader.compile_probe(probe, loader.build.compiler(), guest=True)
    subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-O2",
                    loader.HERE / "guest_init.c", "-o", init], check=True)
    files = {"probe": probe.read_bytes(), "init": init.read_bytes()}
    for binary in (probe, init):
        deps = subprocess.check_output(["ldd", binary], text=True)
        for line in deps.splitlines():
            if "linux-vdso" in line:
                continue
            path = line.split("=>")[-1].strip().split()[0]
            if not path.startswith(("/lib/", "/lib64/", "/usr/lib/")):
                raise ValueError("expected only system libraries")
            files[path[1:]] = Path(path).read_bytes()
    image = root / "initramfs"
    image.write_bytes(archive(files))
    return image


def command(kernel, image, roms=None, bios=None):
    cmd = ["qemu-system-x86_64", "-no-user-config", "-nodefaults",
           "-machine", "pc,accel=tcg", "-cpu", "max", "-smp", "2", "-m", "384M",
           "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
           "-display", "none", "-monitor", "none", "-nic", "none", "-serial", "stdio",
           "-no-reboot", "-kernel", str(kernel), "-initrd", str(image),
           "-append", "console=ttyS0 quiet panic=-1 rdinit=/init -- vg-tcg-probe"]
    if roms:
        cmd.extend(["-L", str(roms)])
    if bios:
        cmd.extend(["-bios", str(bios)])
    return cmd


def unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("duplicate key")
    return result


def parse(log):
    lines = log.splitlines()
    if any("VG_FAILED" in line or "Kernel panic" in line for line in lines):
        raise ValueError("guest failure")
    messages = [line for line in lines if line.startswith(("VG_", "{"))]
    if len(messages) != 4:
        raise ValueError("missing or duplicate messages")
    kernel = re.fullmatch(r"VG_KERNEL ([A-Za-z0-9_.+-]{1,128})", messages[0])
    if messages[2] != "VG_SAMPLING 28 4 13 15":
        raise ValueError("sampling failed")
    usage = re.fullmatch(r"VG_COMPLETE ([1-9][0-9]{0,15}) ([1-9][0-9]{0,9})", messages[3])
    if not kernel or not usage:
        raise ValueError("missing kernel or completion")
    result = json.loads(messages[1], object_pairs_hook=unique)
    expected = {"kernelSelftest": True, "possibleCPUs": 2, "frames": 2827,
                "fallback": 2, "cases": 31, "rollback": True, "recovered": True,
                "attached": False}
    if not isinstance(result, dict) or result.keys() != expected.keys() | {"events", "lost"}:
        raise ValueError("unexpected result")
    for key, value in expected.items():
        if type(result[key]) is not type(value) or result[key] != value:
            raise ValueError("invalid " + key)
    if (any(type(result[k]) is not int or result[k] <= 0 for k in ("events", "lost")) or
            result["lost"] >= 2731 or result["events"] + result["lost"] + 2 != result["frames"]):
        raise ValueError("invalid event totals")
    return {"kernel": kernel[1], "probeElapsedUs": int(usage[1]), "probePeakKiB": int(usage[2]),
            "sampling": {"frames": 28, "events": 4, "perCPU": [13, 15]}, "result": result}


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def summary(runs):
    if not runs or any(r["kernel"] != runs[0]["kernel"] for r in runs):
        raise ValueError("inconsistent guest identity")

    def spread(samples):
        return {"min": min(samples), "median": median(samples), "max": max(samples)}

    return {"schema": "vpnguard.xdp-vm.v1", "kernel": runs[0]["kernel"], "runs": runs,
            "elapsedUs": spread([r["probeElapsedUs"] for r in runs]),
            "peakKiB": spread([r["probePeakKiB"] for r in runs]),
            "lostEvents": spread([r["result"]["lost"] for r in runs]),
            "machine": "qemu-tcg", "network": False, "attachAuthorized": False}


def stage_kernel(path, root, wanted):
    if not path.is_file() or not 0x206 <= path.stat().st_size <= 128 * 1024 * 1024:
        raise ValueError("expected a regular Linux x86 kernel image")
    data = path.read_bytes()
    if data[0x202:0x206] != b"HdrS":
        raise ValueError("missing Linux x86 boot signature")
    if wanted is not None and hashlib.sha256(data).hexdigest() != wanted:
        raise ValueError("unexpected kernel digest")
    kernel = root / "vmlinuz"
    kernel.write_bytes(data)
    return kernel


def run(args):
    if os.geteuid() == 0:
        raise ValueError("run as an unprivileged user")
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        kernel = stage_kernel(args.kernel, root, args.kernel_sha256)
        image = prepare(root)
        cmd = command(kernel, image, args.roms, args.bios)
        runs = []
        for i in range(args.repeat):
            path = args.log if not i else args.log.with_name(f"{args.log.name}.{i+1}")
            with path.open("x+b") as log:
                subprocess.run(cmd, check=True, timeout=120, stdin=subprocess.DEVNULL,
                               stdout=log, stderr=subprocess.STDOUT, cwd=work)
                if log.tell() > 2**20:
                    raise ValueError("excessive guest output")
                log.seek(0)
                runs.append(parse(log.read().decode(errors="replace")))
        result = summary(runs)
        result.update(kernelSha256=digest(kernel), initramfsSha256=digest(image))
        return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True, type=Path)
    parser.add_argument("--kernel-sha256", help="expected SHA-256 from trusted package")
    parser.add_argument("--repeat", type=int, choices=range(1, 6), default=1)
    parser.add_argument("--roms", type=Path)
    parser.add_argument("--bios", type=Path)
    parser.add_argument("--log", required=True, type=Path)
    args = parser.parse_args()
    for name in ("kernel", "roms", "bios"):
        value = getattr(args, name)
        if value:
            setattr(args, name, value.resolve(strict=True))
    print(json.dumps(run(args), sort_keys=True))
