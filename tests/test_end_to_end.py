#!/usr/bin/env python3
"""Local end-to-end test for GHOST — no Docker needed.

Drives the real transmitter packet builders (victim-client/ghost_tx.py) into a
synthetic pcap (carrier packets with the flag in the IP-ID low byte, plus decoy
packets), then runs the real reference solver (solution/ghost_solver.py) and
checks the flag.
"""
import os
import sys
import random
import struct
import importlib.util

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


sys.path.insert(0, ROOT)
import ghost_codec as gc                                   # noqa: E402
tx = load("ghost_tx", os.path.join(ROOT, "victim-client", "ghost_tx.py"))
solver = load("ghost_solver", os.path.join(ROOT, "solution", "ghost_solver.py"))


def write_pcap(path, frames):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i, raw in enumerate(frames):
            f.write(struct.pack("<IIII", i, i * 1000, len(raw), len(raw)))
            f.write(raw)


def build_capture(flag, n_frames, seed=0):
    random.seed(seed)
    src_mac = b"\x02\x00\x00\x00\x00\x02"
    frame = gc.frame_bytes(flag)
    pkts = []
    # start mid-stream so the solver has to find SYNC, not assume offset 0
    for _ in range(random.randint(5, 40)):
        pkts.append(tx.one_packet(src_mac, "192.168.0.2", "192.168.0.255",
                                  random.getrandbits(16),
                                  random.choice(tx.DECOY_DPORTS), b"noise"))
    for _ in range(n_frames):
        for value in frame:
            pkts.append(tx.one_packet(src_mac, "192.168.0.2", "192.168.0.255",
                                      tx.ipid_for_byte(value), tx.CARRIER_DPORT,
                                      b"GHOSTBEACON"))
            if random.random() < tx.DECOY_PROB:
                pkts.append(tx.one_packet(src_mac, "192.168.0.2", "192.168.0.255",
                                          random.getrandbits(16),
                                          random.choice(tx.DECOY_DPORTS),
                                          bytes(random.randint(4, 20))))
    return pkts


def main():
    flag = b"NETSEC{a_byte_per_packet_in_the_ip_id}"
    out = os.path.join(HERE, "ghost_sample.pcap")

    passed = 0
    for seed in range(20):
        write_pcap(out, build_capture(flag, n_frames=3, seed=seed))
        if solver.solve(out, verbose=False) == flag:
            passed += 1
        else:
            print("  seed %d FAILED" % seed)
    print("end-to-end: %d/20 captures decoded correctly" % passed)

    # even a single frame should decode (no error correction needed)
    one = 0
    for seed in range(50):
        write_pcap(out, build_capture(flag, n_frames=1, seed=100 + seed))
        if solver.solve(out, verbose=False) == flag:
            one += 1
    print("single-frame captures decoded: %d/50" % one)

    os.remove(out)
    assert passed == 20 and one == 50, "decode must be 100%%"
    print("OK")


if __name__ == "__main__":
    main()
