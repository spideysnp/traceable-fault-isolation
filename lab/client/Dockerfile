# Probe vantage for the TFI lab. The image holds the network tools the probe
# layer calls through `docker exec`; the client does not run a service.
FROM debian:trixie-slim

LABEL org.opencontainers.image.title="tfi-lab client" \
      org.opencontainers.image.description="Probe vantage for the TFI lab" \
      org.opencontainers.image.licenses="MIT"

# bind9-dnsutils: dig. iputils-ping and iputils-tracepath: ping, tracepath.
# traceroute and iproute2: path and socket probes for later phases.
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      bind9-dnsutils ca-certificates curl iproute2 iputils-ping iputils-tracepath traceroute \
 && rm -rf /var/lib/apt/lists/*

COPY entrypoint.sh /usr/local/bin/tfi-entrypoint
RUN chmod 0755 /usr/local/bin/tfi-entrypoint

ENTRYPOINT ["/usr/local/bin/tfi-entrypoint"]
CMD ["sleep", "infinity"]
