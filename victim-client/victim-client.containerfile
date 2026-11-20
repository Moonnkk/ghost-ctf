FROM docker.io/alpine:3.23

# Pure-python raw sockets — no scapy needed on the victim.
RUN apk add --no-cache python3 iproute2

COPY ghost_codec.py /ghost_codec.py
COPY ghost_tx.py    /ghost_tx.py
COPY entrypoint.sh  /entrypoint.sh
RUN chmod +x /entrypoint.sh /ghost_tx.py

ENTRYPOINT [ "/entrypoint.sh" ]
