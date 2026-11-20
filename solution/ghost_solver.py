#!/usr/bin/env python3
"""GHOST reference solver — the author's intended path. Pure python, no deps.

Usage:
    tcpdump -i eth1 -w ghost.pcap 'udp'       # capture a minute or two
    python3 ghost_solver.py ghost.pcap

Pipeline (the inverse of ghost_tx):
  1. parse Ethernet / IPv4 / UDP from the pcap
  2. keep only the carrier flow: UDP to port 1337
  3. read the parity of every carrier packet's IP-ID, in capture order -> bits
  4. lock onto the 32-bit CCSDS sync marker to find frame boundaries
  5. for each frame: de-interleave, Hamming-decode, read the length byte
  6. majority-vote the decoded flag across all captured frames

This file is NOT shipped to the player. It exists to self-test the lab and to
document the intended solution.
"""
import sys
import os
import struct
import collections

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ghost_codec as gc

CARRIER_DPORT = 1337


def iter_pcap(path):
    with open(path, "rb") as f:
        gh = f.read(24)
        if len(gh) < 24:
            return
        magic = struct.unpack("<I", gh[:4])[0]
        if magic in (0xa1b2c3d4, 0xa1b23c4d):
            end = "<"
        elif magic in (0xd4c3b2a1, 0x4d3cb2a1):
            end = ">"
        else:
            raise ValueError("not a classic pcap file")
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                break
            _, _, incl, _ = struct.unpack(end + "IIII", rh)
            data = f.read(incl)
            if len(data) < incl:
                break
            yield data


def carrier_ipid(frame):
    """Return the IP-ID if `frame` is a UDP packet to CARRIER_DPORT, else None."""
    if len(frame) < 34 or frame[12:14] != b"\x08\x00":
        return None
    ip = frame[14:]
    ihl = (ip[0] & 0x0f) * 4
    if len(ip) < ihl + 8 or ip[9] != 17:          # IPv4 header + UDP
        return None
    ident = struct.unpack("!H", ip[4:6])[0]
    dport = struct.unpack("!H", ip[ihl + 2:ihl + 4])[0]
    if dport != CARRIER_DPORT:
        return None
    return ident


def parity16(x):
    return bin(x).count("1") & 1


def solve(path, verbose=True):
    bits = []
    for fr in iter_pcap(path):
        ident = carrier_ipid(fr)
        if ident is not None:
            bits.append(parity16(ident))

    if verbose:
        print("[*] carrier bits recovered: %d" % len(bits), file=sys.stderr)

    pre = gc.preamble_bits()
    n = gc.PREAMBLE_LEN
    offs = [i for i in range(0, len(bits) - n + 1) if bits[i:i + n] == pre]
    if verbose:
        print("[*] sync markers found: %d" % len(offs), file=sys.stderr)

    results = collections.Counter()
    # frames delimited by two consecutive sync markers
    for a, b in zip(offs, offs[1:]):
        payload = bits[a + n:b]
        try:
            results[gc.decode_payload(payload)] += 1
        except Exception:
            pass
    # plus the trailing frame (sync to end of capture) using the modal frame length
    if len(offs) >= 2:
        gap = collections.Counter(b - a for a, b in zip(offs, offs[1:])).most_common(1)[0][0]
        a = offs[-1]
        payload = bits[a + n:a + gap]
        if len(payload) == gap - n:
            try:
                results[gc.decode_payload(payload)] += 1
            except Exception:
                pass

    if not results:
        if verbose:
            print("[-] no frame decoded", file=sys.stderr)
        return None
    flag, score = results.most_common(1)[0]
    if verbose:
        print("[+] decoded %d frame(s); winner seen %dx" %
              (sum(results.values()), score), file=sys.stderr)
    return flag


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: ghost_solver.py <capture.pcap>", file=sys.stderr)
        sys.exit(2)
    flag = solve(sys.argv[1])
    if flag is None:
        sys.exit(1)
    print(flag.decode(errors="replace"))
