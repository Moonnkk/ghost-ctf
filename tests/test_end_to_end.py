#!/usr/bin/env python3
"""Local end-to-end test for GHOST — no Docker needed.

Generates a realistic capture (carrier packets with IP-ID parity, decoy packets,
burst errors, multiple frames) by driving the *real* transmitter packet builders
from victim-client/ghost_tx.py, writes it as a classic pcap, then runs the
*real* reference solver solution/ghost_solver.py against it and checks the flag.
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


# shared codec lives at the lab root; make "import ghost_codec" resolve to it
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
    frame_bits = gc.frame_bits(flag)
    pre_len = gc.PREAMBLE_LEN
    pkts = []
    # start mid-stream so the solver has to lock sync, not assume offset 0
    for _ in range(random.randint(5, 40)):
        pkts.append(tx.one_packet(src_mac, "192.168.0.2", "192.168.0.255",
                                  random.getrandbits(16),
                                  random.choice(tx.DECOY_DPORTS), b"noise"))
    for _ in range(n_frames):
        noise = set()
        for _ in range(random.randint(*tx.BURSTS_PER_FRAME)):
            start = random.randrange(pre_len, len(frame_bits) - tx.BURST_LEN[1])
            for i in range(start, start + random.randint(*tx.BURST_LEN)):
                noise.add(i)
        for idx, bit in enumerate(frame_bits):
            txbit = bit ^ (1 if idx in noise else 0)
            pkts.append(tx.one_packet(src_mac, "192.168.0.2", "192.168.0.255",
                                      tx.ipid_for_bit(txbit), tx.CARRIER_DPORT,
                                      b"GHOSTBEACON"))
            if random.random() < tx.DECOY_PROB:
                pkts.append(tx.one_packet(src_mac, "192.168.0.2", "192.168.0.255",
                                          random.getrandbits(16),
                                          random.choice(tx.DECOY_DPORTS),
                                          bytes(random.randint(4, 20))))
    return pkts


def main():
    flag = b"NETSEC{h4mming_h1des_in_the_ip_id_parity}"
    out = os.path.join(HERE, "ghost_sample.pcap")

    passed = 0
    for seed in range(20):
        pkts = build_capture(flag, n_frames=6, seed=seed)
        write_pcap(out, pkts)
        got = solver.solve(out, verbose=False)
        if got == flag:
            passed += 1
        else:
            print("  seed %d FAILED -> %r" % (seed, got))
    print("end-to-end: %d/20 captures decoded correctly" % passed)

    # single-frame robustness: can one clean-ish frame be enough?
    one = 0
    for seed in range(50):
        pkts = build_capture(flag, n_frames=1, seed=100 + seed)
        write_pcap(out, pkts)
        if solver.solve(out, verbose=False) == flag:
            one += 1
    print("single-frame captures decoded: %d/50" % one)

    os.remove(out)
    assert passed == 20, "multi-frame decode must be 100%%"
    print("OK")


if __name__ == "__main__":
    main()
