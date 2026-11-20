FROM registry.example.com/templates/clab-base:v1

COPY ghost.clab.yaml /app/topo.clab.yml

COPY config.json /root/.docker/config.json
RUN /app/prepull-images.sh
