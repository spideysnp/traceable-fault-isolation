# Lab resolver: dnsmasq answers for tfi.test and does not forward queries.
FROM alpine:3.22

LABEL org.opencontainers.image.title="tfi-lab resolver" \
      org.opencontainers.image.description="Authoritative dnsmasq resolver for the TFI lab" \
      org.opencontainers.image.licenses="MIT"

RUN apk add --no-cache dnsmasq
COPY dnsmasq.conf /etc/dnsmasq.conf

# Foreground mode with logs on stderr, so `docker logs tfi-resolver` shows each query.
ENTRYPOINT ["dnsmasq", "--keep-in-foreground", "--log-facility=-", "--conf-file=/etc/dnsmasq.conf"]
