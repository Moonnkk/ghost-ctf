# GHOST — Hinweis-Leiter (für die CTF-Plattform)

Drei gestufte Hinweise, gedacht mit Punktabzug. Sie führen durch die drei
Hürden (Kanal finden → Bytes lesen → Frame finden), ohne die eigentliche Arbeit
abzunehmen. Mit allen drei Hinweisen ist die Challenge in **ca. 30–60 min**
lösbar; ohne sie ist das Entdecken des Kanals der offene, KI-resistente Teil.

---

### Hinweis 1 — „Wo ist überhaupt ein Kanal?" (kleiner Abzug)

> Die Nutzlast der Pakete ist langweilig und immer gleich — der Klartext steht
> *nicht* darin. Nimm dir **einen** Flow (gleiche Quelle, gleicher Ziel-Port)
> und vergleiche denselben **Header-Feldwert** über viele Pakete hinweg. Genau
> ein Feld wird pro Paket neu gesetzt und trägt in Wahrheit **ein Byte** des
> Geheimnisses.

### Hinweis 2 — „Welches Feld, und wie?" (mittlerer Abzug)

> Carrier-Flow ist **UDP nach Port 1337** (die anderen Ports sind Decoys). Das
> versteckte Byte sind die **unteren 8 Bit des IP-Identification-Feldes**
> (`ip.id & 0xff`); die oberen 8 Bit sind nur Tarnung. Lies diese Bytes in
> Paket-Reihenfolge und interpretiere sie als **ASCII** — du wirst bereits
> `NETSEC{...}` durchscheinen sehen.

### Hinweis 3 — „Wo fängt es an?" (großer Abzug)

> Der Byte-Strom ist **gerahmt**: Er beginnt mit den zwei Sync-Bytes
> `0xAA 0x55`, danach kommt **ein Längenbyte**, danach genau so viele Flag-Bytes.
> Suche die Sync-Bytes im Strom, lies die Länge, nimm die folgenden Bytes — das
> ist die Flag. (Der Strom wiederholt sich, also reicht ein kurzer Mitschnitt.)

---

## Schwierigkeits-Kalibrierung (Autor)

- Aktuell: ein Byte/Paket im IP-ID-Low-Byte, `DECOY_PROB = 0.3`, kein ECC
  (`victim-client/ghost_tx.py`). Schon ein einzelner Frame dekodiert sauber.
- **Leichter:** einen 4. Hinweis ergänzen, oder die Decoys ganz weglassen
  (`DECOY_PROB = 0`), oder das Framing weglassen (dann steht die Flag roh im
  Byte-Strom und man muss nur `NETSEC{...}` ablesen).
- **Schwerer:** mehr/variablere Decoys, Carrier-Port verstecken, das Byte in ein
  anderes Feld legen (Quellport-Low-Byte, TTL …), oder gleich auf den
  **`hard-fec`**-Branch wechseln (Hamming(7,4) + Interleaver + Parität).
