#!/usr/bin/env python3
"""GHOST reference solver — the author's intended path. Pure python, no deps.

Usage:
    tcpdump -i eth1 -w ghost.pcap udp        # capture ~30 s
    python3 ghost_solver.py ghost.pcap

Pipeline (inverse of ghost_tx):
  1. parse Ethernet / IPv4 / UDP from the pcap
  2. keep only the carrier flow: UDP to port 1337
  3. take the low byte of each carrier packet's IP-ID, in capture order
  4. find the SYNC marker (0xAA 0x55), read the length byte, return that many
     bytes — that's the flag

Not shipped to players; used to self-test the lab and document the intended path.
"""
import sys
import os
import struct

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


def carrier_low_byte(frame):
    """Low byte of the IP-ID if `frame` is a UDP packet to CARRIER_DPORT, else None."""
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
    return ident & 0xff


def solve(path, verbose=True):
    stream = bytearray()
    for fr in iter_pcap(path):
        b = carrier_low_byte(fr)
        if b is not None:
            stream.append(b)
    if verbose:
        print("[*] carrier bytes recovered: %d" % len(stream), file=sys.stderr)
    try:
        flag = gc.decode_stream(stream)
    except ValueError:
        if verbose:
            print("[-] no complete frame found", file=sys.stderr)
        return None
    if verbose:
        print("[+] flag recovered (%d bytes)" % len(flag), file=sys.stderr)
    return flag


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: ghost_solver.py <capture.pcap>", file=sys.stderr)
        sys.exit(2)
    flag = solve(sys.argv[1])
    if flag is None:
        sys.exit(1)
    print(flag.decode(errors="replace"))
