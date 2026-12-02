# GHOST — Covert Channel Exfiltration

A containerlab challenge for *Kommunikations- und Netztechnik*. The whole attack
surface is **bytes on the wire**: there is no binary and no source for the player
to read, so the protocol and its channel coding have to be reconstructed from
captured traffic alone.

---

## Challenge text (player-facing)

> Unsere Kollegen aus dem physical Red-Team haben eine Kali-Maschine im
> Angreifernetz platziert. Ein kompromittierter Host funkt pausenlos – aber im
> Klartext ist nichts zu finden. Die Nutzdaten sind belanglos; interessanter ist,
> *wie* gesendet wird. Angeblich ist der „Kanal" so schlecht, dass die Daten
> **redundant codiert** übertragen werden müssen. Hol dir, was der Host verliert.
>
> Das angegriffene Netz befindet sich auf `eth1`.

Difficulty: hard, but **~1–2 h with the hint ladder** in
[`HINTS.md`](HINTS.md) (3 tiers, meant to cost points). Suggested points: 150.
Without hints it is deliberately open-ended — the discovery of the channel is
the AI-resistant part.

---

## Topology

```
victim-client (192.168.0.2) ──┐
                              ├── bridge ──  (broadcast domain)
attacker-client (.137, Kali) ─┘
```

The victim beacons a directed broadcast (`192.168.0.255:1337`, plus decoys on
other ports) roughly every 30 ms, so a passive sniffer on the bridge sees
everything — no MITM required for the base version.

## What the victim actually does

Every carrier packet carries **one bit** of the flag, hidden as the **parity of
its 16-bit IP identification field**. The bitstream is, in order:

1. the flag prefixed with a 1-byte length,
2. **Hamming(7,4)** forward error correction on every nibble,
3. a **block interleaver** (depth 8) to spread burst errors,
4. a 32-bit **CCSDS sync marker** (`0x1ACFFC1D`) in front of each frame,

sent back to back forever. The transmitter injects a couple of short **burst
errors** into every frame's payload (never the sync marker) and sprinkles
**decoy packets** on other UDP ports — so a naïve "just read the low bit"
approach yields garbage and the player is forced to recover and use the code.

The exact coding chain is defined once in [`ghost_codec.py`](ghost_codec.py) and
shared by the transmitter and the reference solver.

## Files

| Path | Role |
|------|------|
| `ghost_codec.py` | the coding chain (Hamming + interleaver + framing), shared |
| `victim-client/ghost_tx.py` | transmitter (pure-python raw sockets, no deps) |
| `victim-client/entrypoint.sh` | static addressing + launch |
| `ghost.clab.yaml` | topology |
| `challenge.containerfile`, `build.sh`, `config.json` | packaging (from template) |
| `solution/ghost_solver.py` | **author-only** reference solver + intended path |
| `tests/test_end_to_end.py` | offline validation (no Docker) |
| `SOLUTION.md` | **author-only** walkthrough, difficulty knobs, AI-resistance notes |

> ⚠️ `solution/` and `SOLUTION.md` must **not** ship to players.

## Deploy

The flag and the registry login are **not** in the repo (see `.gitignore`);
create them from the `*.example` files at deploy time.

1. `cp flag.txt.example flag.txt` and put the real flag in it (≤ 255 bytes).
   Place that file at `/app/flag.txt` on the challenge host — it is bind-mounted
   to the victim's `/flag.txt`.
2. `cp config.json.example config.json`, set your registry host and fill the
   login (`echo -n user:password | base64`).
3. `./build.sh` to build and push the images.
4. The attacker SSHes into the Kali node on port 2222.

## Validate offline (no Docker)

```bash
python3 tests/test_end_to_end.py
```

This drives the real transmitter builders into a synthetic pcap and runs the
real solver against it (expect `20/20`).
