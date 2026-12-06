#!/usr/bin/env python3
"""Measure acknowledged TCP payload throughput on a controlled fixture."""
import argparse
import json
import socket
import struct
import threading
import time

CHUNK = b"\x00" * 65536
MAX_BYTES = 64 << 20


def receive(sock, remaining):
    while remaining:
        block = sock.recv(min(len(CHUNK), remaining))
        if not block:
            raise OSError("unexpected end of stream")
        remaining -= len(block)


def send(sock, remaining):
    while remaining:
        amount = min(len(CHUNK), remaining)
        sock.sendall(CHUNK[:amount])
        remaining -= amount


def handle(sock, peer):
    with sock:
        sock.settimeout(8)
        header = bytearray()
        while len(header) < 5:
            block = sock.recv(5 - len(header))
            if not block:
                raise OSError("missing request")
            header += block
        direction, size = struct.unpack("!cI", header)
        if not (0 < size <= MAX_BYTES):
            raise ValueError("invalid transfer size")
        sock.sendall(socket.inet_aton(peer[0]))
        if direction == b"u":
            receive(sock, size)
            sock.sendall(b"A")
        elif direction == b"d":
            send(sock, size)
        else:
            raise ValueError("invalid direction")


def fixture(listener, count=None):
    total = 0
    while count is None or total < count:
        sock, peer = listener.accept()
        handle(sock, peer)
        total += 1


def sample(host, port, size, rounds):
    rows = []
    for _ in range(rounds):
        for direction in (b"u", b"d"):
            with socket.create_connection((host, port), timeout=8) as sock:
                sock.sendall(struct.pack("!cI", direction, size))
                peer = bytearray()
                while len(peer) < 4:
                    part = sock.recv(4 - len(peer))
                    if not part:
                        raise OSError("missing peer address")
                    peer += part
                start = time.perf_counter_ns()
                if direction == b"u":
                    send(sock, size)
                    if sock.recv(1) != b"A":
                        raise OSError("receiver did not acknowledge the payload")
                else:
                    receive(sock, size)
                elapsed = time.perf_counter_ns() - start
            rows.append({"direction": "upload" if direction == b"u" else "download",
                         "bytes": size, "durationMs": elapsed / 1e6,
                         "mbps": size * 8000 / elapsed, "peer": socket.inet_ntoa(peer)})
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("serve", "sample", "local"))
    parser.add_argument("host", nargs="?", default="127.0.0.1")
    parser.add_argument("port", type=int, nargs="?", default=0)
    parser.add_argument("--mib", type=int, choices=range(1, 65), default=16)
    parser.add_argument("--rounds", type=int, choices=range(1, 11), default=3)
    args = parser.parse_args()
    size = args.mib << 20
    if args.mode == "sample":
        print(json.dumps(sample(args.host, args.port, size, args.rounds)))
        return
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((args.host, args.port))
        listener.listen()
        if args.mode == "serve":
            print("ready", flush=True)
            fixture(listener)
        else:
            worker = threading.Thread(target=fixture, args=(listener, 2 * args.rounds), daemon=True)
            worker.start()
            rows = sample(args.host, listener.getsockname()[1], size, args.rounds)
            worker.join(timeout=8)
            print(json.dumps(rows))


if __name__ == "__main__":
    main()
