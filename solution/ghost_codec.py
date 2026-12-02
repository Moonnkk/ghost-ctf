"""GHOST codec — simple covert framing (easy edition).

The flag is carried **one byte per packet** in the low 8 bits of each carrier
packet's 16-bit IP identification field; the high 8 bits are random camouflage,
so the IDs look like normal, varied IP-IDs. The byte stream is framed so a
sniffer can find the start and length without guessing:

    frame = SYNC (0xAA 0x55)  ||  length (1 byte)  ||  flag bytes

The frame is sent back to back, forever. No error-correcting code and no
interleaving — just a covert channel plus framing. This module is the single
source of truth shared by:

  * the victim transmitter  (victim-client/ghost_tx.py)
  * the reference solver    (solution/ghost_solver.py)
"""

SYNC = b"\xaa\x55"


def frame_bytes(flag):
    """Build one on-wire frame: SYNC || length || flag."""
    flag = bytes(flag)
    if len(flag) > 255:
        raise ValueError("flag too long for a 1-byte length field")
    return SYNC + bytes([len(flag)]) + flag


def decode_stream(byte_stream):
    """Find the first complete frame in a byte stream and return the flag.

    `byte_stream` is the sequence of carrier IP-ID low bytes, in capture order.
    Raises ValueError if no complete frame is present.
    """
    b = bytes(byte_stream)
    i = b.find(SYNC)
    while i != -1:
        if i + 3 <= len(b):
            n = b[i + 2]
            start = i + 3
            if start + n <= len(b):
                return b[start:start + n]
        i = b.find(SYNC, i + 1)
    raise ValueError("no complete frame found")
