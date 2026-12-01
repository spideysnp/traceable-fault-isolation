# Fault injector and capture image for the TFI lab. The image never joins a lab
# network on its own: the experiment script runs the image inside the network
# namespace of a lab container (docker run --network container:<name>), so
# iptables rules land in the web namespace and tcpdump sees client traffic.
# The lab containers stay unchanged, and the agent probe allowlist holds no
# firewall listing tool, so the agent never sees an injected rule.
FROM alpine:3.22

LABEL org.opencontainers.image.title="tfi-lab injector" \
      org.opencontainers.image.description="iptables and tcpdump for fault injection and capture in the TFI lab" \
      org.opencontainers.image.licenses="MIT"

RUN apk add --no-cache iptables iptables-legacy iproute2 tcpdump
