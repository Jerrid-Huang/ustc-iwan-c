#!/usr/bin/env python3
"""Measure an already running LOCAL iwan-client socks + --no-tun echo mirror.

No external destination / DNS, privilege, credential, or third-party package.
One full-duplex echo and client write-half-close per sample. Timings are
diagnostic, not CI thresholds. See docs/perf-plan.md for setup.
"""
import argparse
from contextlib import ExitStack
import json
import os
import socket
import statistics
import threading
import time


def recv_exact(sock, n):
    parts = bytearray()
    while len(parts) < n:
        chunk = sock.recv(n - len(parts))
        if not chunk:
            raise EOFError(f"expected {n} bytes, got {len(parts)}")
        parts.extend(chunk)
    return bytes(parts)


def connect(port):
    sock = socket.create_connection(("127.0.0.1", port), timeout=15)
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.sendall(b"\x05\x01\x00")
        if recv_exact(sock, 2) != b"\x05\x00":
            raise ValueError("SOCKS greeting rejected")
        # Benchmark address range; the local no-TUN server echoes in process.
        sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("198.18.0.1")
                     + (12345).to_bytes(2, "big"))
        if recv_exact(sock, 10)[:4] != b"\x05\x00\x00\x01":
            raise ValueError("SOCKS CONNECT rejected")
        return sock
    except BaseException:
        sock.close()
        raise


def transfer(sock, data):
    # Drain concurrently: sendall-before-recv can deadlock when both the
    # socket and the echo peer's receive windows have filled.
    errors = []

    def send():
        try:
            sock.sendall(data)
            sock.shutdown(socket.SHUT_WR)
        except OSError as exc:
            errors.append(exc)

    sender = threading.Thread(target=send)
    received = 0
    start = time.perf_counter()
    sender.start()
    try:
        while received < len(data):
            chunk = sock.recv(128 * 1024)
            if not chunk or chunk != data[received:received + len(chunk)]:
                raise ValueError(f"short or incorrect echo at byte {received}")
            received += len(chunk)
        elapsed = time.perf_counter() - start
        # No duplicate tail is allowed after the complete echo or after FIN.
        if sock.recv(1):
            raise ValueError("unexpected bytes after the echoed payload")
    finally:
        sender.join()
    if errors:
        raise errors[0]
    return len(data) / elapsed / 1e6


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=11081,
                        help="test SOCKS listener on 127.0.0.1")
    parser.add_argument("--bytes", type=int, default=8 * 1024**2 + 173)
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--idle", type=int, default=0,
                        help="additional established, idle connections")
    parser.add_argument("--rtts", type=int, default=100,
                        help="4-byte request/reply samples per round")
    args = parser.parse_args()
    if not (0 < args.port < 65536 and 0 < args.bytes <= 128 * 1024**2
            and args.rounds > 0 and 0 <= args.idle <= 32 and args.rtts >= 0):
        parser.error("check port, payload (1..128MiB), rounds, idle (0..32) and RTTs")
    data = memoryview(os.urandom(args.bytes))
    rtts, rates = [], []
    with ExitStack() as stack:
        for _ in range(args.idle):
            stack.enter_context(connect(args.port))
        for _ in range(args.rounds):
            with connect(args.port) as sock:
                for i in range(args.rtts):
                    ping = (i % 2**32).to_bytes(4, "big")
                    start = time.perf_counter_ns()
                    sock.sendall(ping)
                    if recv_exact(sock, 4) != ping:
                        raise ValueError("incorrect interactive echo")
                    rtts.append((time.perf_counter_ns() - start) / 1000)
                rates.append(transfer(sock, data))
    rtts.sort()
    print(json.dumps({
        "verified_bytes_per_flow": args.bytes, "idle_flows": args.idle,
        "echo_MBps": rates, "median_MBps": statistics.median(rates),
        "rtt_samples": len(rtts),
        "p50_us": statistics.median(rtts) if rtts else None,
        "p95_us": rtts[int(.95 * (len(rtts) - 1))] if rtts else None,
    }))


if __name__ == "__main__":
    main()
