"""Build the standalone probe. The generated ELF is inspected, then embedded."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

if __package__:
    from . import build, corpus
else:
    import build, corpus

HERE = Path(__file__).resolve().parent


def compile_probe(destination, clang, *, guest=False):
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        corpus.header(root / "corpus.h")
        path = root / "observer.o"
        build.build(path, clang)
        raw = path.read_bytes()
        build.inspect_object(raw)
        header = root / "embedded.h"
        header.write_text("static const unsigned char embedded[] __attribute__((aligned(8))) = {\n"
                          + "\n".join("".join(f"{n}," for n in raw[i:i+32])
                                      for i in range(0, len(raw), 32)) + "\n};\n")
        probe = root / "probe"
        extra = ["-DVG_TCG_GUEST", "guest_sample.c"] if guest else []
        subprocess.run(["cc", "-O2", "-Wall", "-Wextra", "-Werror", "-std=gnu11",
                        "-I", str(root), "loader.c", "session.c", "matrix.c", *extra, "-l:libbpf.so.1",
                        "-o", probe], check=True, cwd=HERE)
        # Userspace ABI inspection only. Never invoke the kernel test as a build step.
        subprocess.run([probe, "--inspect"], check=True, capture_output=True)
        with destination.open("xb") as out, probe.open("rb") as source:
            shutil.copyfileobj(source, out)
            os.fchmod(out.fileno(), 0o700)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="new binary outside the source tree")
    parser.add_argument("--clang", default=build.compiler())
    args = parser.parse_args()
    compile_probe(args.destination, args.clang)
