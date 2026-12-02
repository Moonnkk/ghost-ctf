# GHOST — Covert Channel Exfiltration

A containerlab challenge for *Kommunikations- und Netztechnik*. The whole attack
surface is **bytes on the wire**: there is no binary and no source for the player
to read, so the covert channel has to be found and reconstructed from captured
traffic alone.

> This `main` branch is the **approachable edition** (no error-correcting codes,
> no crypto). The harder edition with Hamming(7,4) + interleaving lives on the
> **`hard-fec`** branch.

---

## Challenge text (player-facing)

> Unsere Kollegen aus dem physical Red-Team haben eine Kali-Maschine im
> Angreifernetz platziert. Ein kompromittierter Host funkt pausenlos – aber im
> Klartext ist nichts zu finden. Die Nutzdaten sind belanglos; das Geheimnis
> steckt darin, *wie* gesendet wird. Hol dir, was der Host verliert.
>
> Das angegriffene Netz befindet sich auf `eth1`.

Difficulty: medium. With the hint ladder in [`HINTS.md`](HINTS.md) (3 tiers,
meant to cost points) it is a **~30–60 min** solve; without hints the discovery
of the channel is the open-ended, AI-resistant part. Suggested points: 100.

---

## Topology

```
victim-client (192.168.0.2) ──┐
                              ├── bridge ──  (broadcast domain)
attacker-client (.137, Kali) ─┘
```

The victim beacons a directed broadcast (`192.168.0.255:1337`, plus decoys on
other ports), so a passive sniffer on the bridge sees everything — no MITM
required.

## What the victim actually does

Each carrier packet carries **one byte** of the flag, hidden in the **low 8 bits
of its IP identification field** (the high 8 bits are random, so the IDs look
normal). The byte stream is framed so it can be found and bounded:

```
frame = SYNC (0xAA 0x55)  ||  length (1 byte)  ||  flag bytes
```

sent back to back forever. Decoy packets on other UDP ports provide light
camouflage, so the player still has to figure out which flow is the carrier.
No error-correcting code, no interleaving, no crypto — just a covert channel
plus framing. The scheme is defined once in [`ghost_codec.py`](ghost_codec.py)
and shared by the transmitter and the reference solver.

## Files

| Path | Role |
|------|------|
| `ghost_codec.py` | the framing scheme (SYNC + length), shared |
| `victim-client/ghost_tx.py` | transmitter (pure-python raw sockets, no deps) |
| `victim-client/entrypoint.sh` | static addressing + launch |
| `ghost.clab.yaml` | topology |
| `challenge.containerfile`, `build.sh`, `config.json.example` | packaging |
| `solution/ghost_solver.py` | **author-only** reference solver + intended path |
| `HINTS.md` | **author-only** 3-tier hint ladder for the platform |
| `tests/test_end_to_end.py` | offline validation (no Docker) |
| `SOLUTION.md` | **author-only** walkthrough + difficulty knobs |

> ⚠️ `solution/`, `SOLUTION.md` and `HINTS.md` must **not** ship to players as
> files — load the hints into the platform's hint system instead.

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

Drives the real transmitter builders into a synthetic pcap and runs the real
solver against it (expect `20/20` and `50/50`).

## License

GPL-3.0-or-later — see [`LICENSE`](LICENSE). Copyleft: forks and derivatives
must stay under the GPL and ship their source.

> Note: before using this as a live challenge, strip the author-only spoilers
> (`solution/`, `SOLUTION.md`, `HINTS.md`) from what players can reach.
