"""Offline compilation only. Never open kernel maps or attach a program."""

import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile


def compiler():
    return os.environ.get("CLANG") or shutil.which("clang-19") or "clang"


def inspect_object(raw):
    """Sanity check our compiler output. This does not replace the verifier."""
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", raw)
    if header[0][:6] != b"\x7fELF\x02\x01" or header[1:3] != (1, 247):
        raise ValueError("expected a little-endian eBPF ELF object")
    offset, size, count, strings = header[6], *header[-3:]
    if size != 64 or strings >= count or offset + size * count > len(raw):
        raise ValueError("invalid section table")
    table = [struct.unpack_from("<IIQQQQIIQQ", raw, offset + i * size)
             for i in range(count)]
    start, length = table[strings][4:6]
    names = raw[start:start + length]
    sections = {}
    for entry in table:
        name = names[entry[0]:].split(b"\0", 1)[0]
        start, length = entry[4:6]
        sections[name] = raw[start:start + length]
    for name in (b".maps", b".relxdp", b".BTF", b".BTF.ext", b"xdp"):
        if not sections.get(name):
            raise ValueError(f"missing section {name!r}")
    if sections.get(b"license") != b"GPL\0":
        raise ValueError("unexpected license")
    program = sections[b"xdp"]
    insns = list(struct.iter_unpack("<BBhi", program))
    helpers = {(regs, imm) for op, regs, _, imm in insns if op == 0x85}
    # BPF_FUNC_map_lookup_elem and BPF_FUNC_ringbuf_output only.
    if helpers != {(0, 1), (0, 130)}:
        raise ValueError(f"unexpected calls {helpers}")
    # Require the compiler's explicit MOV r0, XDP_PASS just before each
    # EXIT. Reject jumps that would bypass that MOV, including JA32.
    exits = {i for i, (op, _, _, _) in enumerate(insns) if op == 0x95}
    targets = {i + 1 + (imm if op == 0x06 else off)
               for i, (op, _, off, imm) in enumerate(insns)
               if op & 7 in (5, 6) and op not in (0x85, 0x95)}
    if not exits or exits & targets or any(
            i == 0 or insns[i - 1] not in ((0xb7, 0, 0, 2), (0xb4, 0, 0, 2))
            for i in exits):
        raise ValueError("expected only explicit XDP_PASS returns")
    return {"target": "bpfel", "instructionSlots": len(insns),
            "attachAuthorized": False, "verifierTested": False}


def build(destination, clang):
    here = Path(__file__).resolve().parent
    multiarch = subprocess.check_output(["cc", "-print-multiarch"], text=True).strip()
    with tempfile.TemporaryDirectory() as temp:
        output = Path(temp) / "observer.o"
        subprocess.run([clang, "-target", "bpfel", "-O2", "-g", "-Wall", "-Wextra",
                        "-Werror", "-fdebug-compilation-dir=.", f"-I/usr/include/{multiarch}",
                        "-c", "observer.bpf.c", "-o", output], check=True, cwd=here)
        data = output.read_bytes()
    info = inspect_object(data)
    with destination.open("xb") as target:
        target.write(data)
    return info


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="new .o file outside the source tree")
    parser.add_argument("--clang", default=compiler())
    options = parser.parse_args()
    print(json.dumps(build(options.destination, options.clang), sort_keys=True))
