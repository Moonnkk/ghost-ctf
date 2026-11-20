#! /bin/sh
# Builds the victim role image and the challenge image, then pushes both.
# Rename the registry host / challenge slug to match your infrastructure.

set -e

REG=registry.example.com
CHALL=ghost

docker build -f victim-client/victim-client.containerfile \
    victim-client -t "$REG/challenges/$CHALL/victim-client"

# BuildKit does not support custom runtimes like Sysbox, so the challenge image
# (which runs containerlab inside) needs the legacy builder.
DOCKER_BUILDKIT=0 docker build -f challenge.containerfile \
    . -t "$REG/challenges/$CHALL/challenge"

for image in victim-client challenge; do
    docker image push "$REG/challenges/$CHALL/$image"
done
