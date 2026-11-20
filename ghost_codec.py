"""GHOST codec — shared coding chain for the covert exfiltration challenge.

This module is the single source of truth for how the flag is turned into a
stream of bits and back. It is used by:

  * the victim transmitter  (victim-client/ghost_tx.py)  — TX direction
  * the reference solver     (solution/ghost_solver.py)  — RX direction

TX chain (flag -> wire bits):

    plaintext = len(flag) as 1 byte  ||  flag bytes
    bits      = plaintext, MSB first
    coded     = Hamming(7,4) applied to every nibble            (channel coding)
    coded     = zero-padded up to a multiple of INTERLEAVE_DEPTH
    payload   = block interleaving of `coded`, depth D          (burst protection)
    frame     = PREAMBLE_BITS of PREAMBLE_WORD  ||  payload      (frame sync)

The frame is sent back to back, forever. Every single bit is carried by one
packet: the parity (popcount mod 2) of that packet's 16-bit IP identification
field equals the bit. A noisy "channel" flips some payload parities in short
bursts — the Hamming code plus the interleaver are there to repair exactly that.

RX is the inverse: lock onto the sync word, measure the payload length from the
distance between two sync words, de-interleave, then Hamming-decode codeword by
codeword, reading the length byte first.
"""

PREAMBLE_WORD = 0x1ACFFC1D   # CCSDS attached sync marker (32 bit), clean, never corrupted
PREAMBLE_LEN = 32
INTERLEAVE_DEPTH = 8


# --------------------------------------------------------------------------
# bit helpers
# --------------------------------------------------------------------------
def bytes_to_bits(data):
    bits = []
    for byte in data:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    return bits


def bits_to_bytes(bits):
    out = bytearray()
    usable = len(bits) - (len(bits) % 8)
    for i in range(0, usable, 8):
        b = 0
        for j in range(8):
            b = (b << 1) | (bits[i + j] & 1)
        out.append(b)
    return bytes(out)


def preamble_bits():
    return [(PREAMBLE_WORD >> i) & 1 for i in range(PREAMBLE_LEN - 1, -1, -1)]


# --------------------------------------------------------------------------
# Hamming(7,4)
# codeword layout (1-indexed): [p1, p2, d0, p3, d1, d2, d3]
# --------------------------------------------------------------------------
def hamming74_encode_nibble(d):
    d0, d1, d2, d3 = d
    p1 = d0 ^ d1 ^ d3
    p2 = d0 ^ d2 ^ d3
    p3 = d1 ^ d2 ^ d3
    return [p1, p2, d0, p3, d1, d2, d3]


def hamming74_decode_cw(c):
    c = list(c)
    s1 = c[0] ^ c[2] ^ c[4] ^ c[6]
    s2 = c[1] ^ c[2] ^ c[5] ^ c[6]
    s3 = c[3] ^ c[4] ^ c[5] ^ c[6]
    syn = s1 | (s2 << 1) | (s3 << 2)      # 1..7 => bit position of the single error
    if 1 <= syn <= 7:
        c[syn - 1] ^= 1
    return [c[2], c[4], c[5], c[6]]


def hamming74_encode_bits(bits):
    assert len(bits) % 4 == 0, "bit length must be a multiple of 4"
    out = []
    for i in range(0, len(bits), 4):
        out.extend(hamming74_encode_nibble(bits[i:i + 4]))
    return out


def hamming74_decode_bits(coded):
    out = []
    for i in range(0, len(coded) - (len(coded) % 7), 7):
        out.extend(hamming74_decode_cw(coded[i:i + 7]))
    return out


# --------------------------------------------------------------------------
# block interleaver (depth D): write row-major into D x W, read column-major
# --------------------------------------------------------------------------
def block_interleave(bits, depth):
    n = len(bits)
    assert n % depth == 0, "length must be a multiple of the interleave depth"
    w = n // depth
    out = [0] * n
    k = 0
    for col in range(w):
        for row in range(depth):
            out[k] = bits[row * w + col]
            k += 1
    return out


def block_deinterleave(bits, depth):
    n = len(bits)
    assert n % depth == 0
    w = n // depth
    out = [0] * n
    k = 0
    for col in range(w):
        for row in range(depth):
            out[row * w + col] = bits[k]
            k += 1
    return out


# --------------------------------------------------------------------------
# high level: flag -> payload bits (no preamble) and back
# --------------------------------------------------------------------------
def encode_payload(flag_bytes):
    """Return the interleaved, Hamming-coded payload bits for one frame."""
    if len(flag_bytes) > 255:
        raise ValueError("flag too long for a 1-byte length field")
    plaintext = bytes([len(flag_bytes)]) + flag_bytes
    bits = bytes_to_bits(plaintext)
    coded = hamming74_encode_bits(bits)
    pad = (-len(coded)) % INTERLEAVE_DEPTH
    coded += [0] * pad
    return block_interleave(coded, INTERLEAVE_DEPTH)


def decode_payload(payload_bits):
    """Inverse of encode_payload. Raises ValueError if it does not add up."""
    if len(payload_bits) % INTERLEAVE_DEPTH != 0:
        raise ValueError("payload length not a multiple of interleave depth")
    coded = block_deinterleave(payload_bits, INTERLEAVE_DEPTH)
    data_bits = hamming74_decode_bits(coded)
    data = bits_to_bytes(data_bits)
    if not data:
        raise ValueError("empty payload")
    n = data[0]
    if len(data) < 1 + n:
        raise ValueError("payload shorter than its declared length")
    return data[1:1 + n]


def frame_bits(flag_bytes):
    """Full on-wire frame: preamble followed by the coded payload."""
    return preamble_bits() + encode_payload(flag_bytes)
