# GHOST — Intended Solution (AUTHOR ONLY — do not ship)

> This is the **approachable edition** (main branch). The Hamming/interleaver
> edition is on `hard-fec` and has its own solution in that branch's history.

## TL;DR

The flag is carried **one byte per packet** in the low byte of the IP-ID of the
carrier flow (UDP → `:1337`). The byte stream is framed `SYNC(0xAA 0x55) ||
length || flag`. Read the carrier low bytes in order, find the SYNC, read the
length, take that many bytes.

Reference solver: `solution/ghost_solver.py` (`python3 ghost_solver.py cap.pcap`).

## Intended path

1. **Capture** on Kali: `tcpdump -i eth1 -w ghost.pcap udp` (~30 s is plenty —
   the stream repeats, and a single frame already decodes).
2. **Notice there's a channel.** Payloads are constant (`GHOSTBEACON`); the only
   per-packet attacker-controlled field that looks random is the **IP
   identification**. This hypothesis-forming step is the part an assistant can't
   do for the player — it needs looking at the capture.
3. **Isolate the carrier.** Decoys ride on ports 137/5353/9100/161; carriers on
   1337. Filter to the carrier flow, in capture order.
4. **Read bytes.** `byte = ip.id & 0xff` for each carrier packet. Dumping them as
   ASCII already shows `…NETSEC{…}…` repeating.
5. **Frame it.** Find `0xAA 0x55`, next byte is the length, the following bytes
   are the flag. Clean, deterministic, no error correction needed.

## Why this still resists one-shot AI solving

No binary and no source reach the player (or an assistant): only pasted captures.
The graded insight — "the flag byte is the low byte of the IP-ID on the 1337
flow" — has to be discovered from traffic. Once known, an assistant can of course
help write the trivial extractor; that's fine, the discovery is the point. (The
`hard-fec` branch raises the bar further with channel coding.)

## Difficulty knobs

| Knob | Where | Effect |
|------|-------|--------|
| `DECOY_PROB`, `DECOY_DPORTS` | `ghost_tx.py` | camouflage; `0` makes the carrier obvious |
| carrier field | `ghost_tx.py` `ipid_for_byte` | move the byte to src-port low byte, TTL, … |
| `SYNC` / framing | `ghost_codec.py` | drop framing → flag sits raw in the byte stream (easiest) |
| `BYTE_INTERVAL` | `ghost_tx.py` | slower = stealthier but longer capture |
| whole scheme | branch | switch to `hard-fec` for Hamming(7,4) + interleaving |

## Sanity checks before shipping

- `python3 tests/test_end_to_end.py` → `20/20` and `50/50`.
- Keep `solution/`, `SOLUTION.md`, `HINTS.md` out of the player bundle (load the
  hints into the platform instead).
- Set a real flag at `/app/flag.txt` (≤ 255 bytes).
