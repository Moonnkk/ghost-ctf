# GHOST — Intended Solution (AUTHOR ONLY — do not ship)

## TL;DR

The flag leaks one bit per packet as the **parity of the IP-ID** of the carrier
flow (UDP → `:1337`). The bitstream is CCSDS-framed, interleaved (depth 8) and
Hamming(7,4)-coded. Recover bits in order, lock the sync word, de-interleave,
Hamming-decode, read the length byte, majority-vote across frames.

Reference solver: `solution/ghost_solver.py` (`python3 ghost_solver.py cap.pcap`).

## The intended path, step by step

1. **Capture.** On the Kali node, passively sniff the broadcast segment:
   ```bash
   tcpdump -i eth1 -w ghost.pcap udp
   ```
   Let it run ~2 minutes (needs ≥ 2 full frames; more is better for voting).

2. **Notice there's a channel at all.** Payloads are constant (`GHOSTBEACON`),
   ports/decoys vary, lengths vary. The only field that both *looks* random and
   *is attacker-controlled per packet* is the **IP identification**. Everything
   else (TTL, src port on carriers, payload) is static or obvious noise. This is
   the crux and the part an LLM cannot do for the player: it requires staring at
   a large capture and forming the hypothesis.

3. **Isolate the carrier.** Decoys ride on ports 137/5353/9100/161; carriers on
   1337 with a fixed `GHOSTBEACON` payload. Filter to the carrier flow, in
   capture order.

4. **Extract bits.** For each carrier packet, `bit = popcount(ip.id) & 1`.
   (The player must discover it's *parity*, not the low bit — the low bit alone
   decodes to noise.)

5. **Frame sync.** Scan the bitstream for the recurring 32-bit marker
   `0x1ACFFC1D`. The distance between two markers is the frame length; the 32
   bits after a marker up to the next are one payload.

6. **De-interleave + FEC.** Reshape the payload as a depth-8 block interleaver
   (read column-major → write row-major), then Hamming(7,4)-decode every 7-bit
   codeword (this *corrects* the injected burst errors). First decoded byte is
   the length; the next *length* bytes are the flag.

7. **Combine frames.** Any single frame may still fail (two burst errors landing
   in one codeword). Decode every frame in the capture and take the majority —
   that's why a longer capture is needed.

## Why this resists AI help

- **No artifact to hand over.** There is no binary and no source for the player
  (and therefore for an assistant) to read. The assistant only ever sees what
  the player pastes.
- **The key insight is perceptual + statistical.** "The bit is the *parity* of
  the IP-ID on the 1337 flow" has to be discovered from a big capture. An
  assistant can recite covert-channel theory but can't find *which* field in
  *this* capture without the player doing the legwork and feeding it back.
- **Layered, order-dependent decoding.** Even once the channel is known, the
  interleaver depth, the Hamming layout and the frame marker all have to be
  reverse-engineered in the right order; a wrong guess at any layer produces
  plausible-looking garbage, which punishes pattern-matching.
- **Volume.** Correct recovery needs multiple frames and majority voting over
  thousands of packets — not something an assistant can carry in context.

An assistant *can* still help once the player has figured out the structure
(e.g. "write me a Hamming(7,4) decoder"). That's acceptable: the graded insight
is the discovery, not the boilerplate.

## Difficulty knobs (`victim-client/ghost_tx.py` + `ghost_codec.py`)

| Knob | Where | Effect |
|------|-------|--------|
| `BURSTS_PER_FRAME`, `BURST_LEN` | tx | more/longer bursts → more frames needed; keep total ≤ interleave depth per codeword or it becomes unsolvable |
| `DECOY_PROB`, `DECOY_DPORTS` | tx | thicker camouflage; harder to spot the carrier |
| `BIT_INTERVAL` | tx | slower = stealthier but longer capture |
| `INTERLEAVE_DEPTH` | codec | deeper interleaver = harder to guess |
| `PREAMBLE_WORD` | codec | change the marker so it isn't googgle-able as "CCSDS" |
| carrier field | tx `ipid_for_bit` | move the channel to TTL LSB, flow-label, src-port parity… |

### Harder variants

- **MITM-only:** change `DST_IP` to a unicast peer (add a `sink` node at `.1`)
  so the carrier is *not* broadcast. The player then has to ARP-spoof into the
  path first — chains the earlier lab skills onto this one. IP-ID survives
  kernel forwarding, so the channel still works through the MITM.
- **Timing channel:** drop the IP-ID trick and encode bits in inter-packet gaps
  (short/long). Maximally AI-resistant (needs real measurement + de-jitter), but
  flakier to run in containers.
- **Two-field split / spread spectrum:** carry alternate bits on two different
  fields, or XOR the stream with a known PN sequence the player must find.

## Sanity checks before shipping

- `python3 tests/test_end_to_end.py` → `20/20`.
- Confirm `solution/` and `SOLUTION.md` are excluded from the player bundle.
- Set a real flag at `/app/flag.txt` (≤ 255 bytes).
