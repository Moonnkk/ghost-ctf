# GHOST — Hinweis-Leiter (für die CTF-Plattform)

Drei gestufte Hinweise, gedacht mit Punktabzug. Sie führen durch die drei
Hürden (Kanal finden → Bits lesen + Frame-Sync → Decodier-Kette), ohne die
eigentliche Arbeit abzunehmen. Mit allen drei Hinweisen ist die Challenge in
**ca. 1–2 h** lösbar; ohne sie ist sie deutlich offener.

---

### Hinweis 1 — „Wo ist überhaupt ein Kanal?" (kleiner Abzug)

> Die Nutzlast der Pakete ist langweilig und immer gleich — der Klartext steht
> *nicht* darin. Nimm dir **einen** Flow (gleiche Quelle, gleicher Ziel-Port)
> und vergleiche denselben **Header-Feldwert** über viele Pakete hinweg. Genau
> ein Feld ist pro Paket frei wählbar, sieht „zufällig" aus und trägt in
> Wahrheit **ein Bit** Information.

### Hinweis 2 — „Welches Feld, und wie?" (mittlerer Abzug)

> Carrier-Flow ist **UDP nach Port 1337** (die anderen Ports sind Decoys). Das
> übertragene Bit ist die **Parität** (XOR aller 16 Bit) des **IP-Identification-
> Feldes**. Lies die Pakete in Reihenfolge, bilde den Bitstrom, und suche darin
> einen **wiederkehrenden 32-Bit-Sync-Marker** — der grenzt die Frames ab.
> (Der Marker ist ein bekannter Standardwert; Stichwort *CCSDS attached sync*.)

### Hinweis 3 — „Die Decodier-Kette" (großer Abzug)

> Zwischen zwei Markern liegt genau ein Frame; der Abstand ist die Framelänge.
> Die Payload ist ein **Block-Interleaver der Tiefe 8** (schreibe die Bits
> zeilenweise in eine 8×W-Matrix, lies spaltenweise — zum Decodieren umgekehrt)
> über **Hamming(7,4)**-Codewörtern. Nach dem De-Interleaving jedes 7-Bit-Wort
> Hamming-decodieren (das **korrigiert** die eingestreuten Bitfehler). Das
> **erste** decodierte Byte ist die Länge, danach kommt die Flag. Einzelne
> Frames können kippen — schneide **mehrere** mit und nimm die Mehrheit.

---

## Schwierigkeits-Kalibrierung (Autor)

Aktuell so eingestellt, dass ein kurzer Capture reicht und je Frame meist
fehlerfrei durchläuft:

- `DECOY_PROB = 0.3`, `BURSTS_PER_FRAME = (1,1)`, `BURST_LEN = (2,4)`
  (in `victim-client/ghost_tx.py`)

Härter machen (siehe `SOLUTION.md`): Decoys hoch, mehr/längere Bursts, tieferer
Interleaver, Marker tauschen, oder auf die MITM-/Timing-Variante wechseln.
Leichter machen: einen weiteren Hinweis ergänzen oder die Parität durch das
schlichte **LSB** der IP-ID ersetzen (`ipid_for_bit`).
