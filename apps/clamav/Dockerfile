# syntax=docker/dockerfile:1.7

FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

LABEL org.opencontainers.image.title="TeleShield clamav-service" \
      org.opencontainers.image.description="ClamAV nativo multi-arch (amd64/arm64) para TeleShield" \
      org.opencontainers.image.licenses="GPL-2.0"

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        clamav \
        clamav-daemon \
        clamav-freshclam \
        clamdscan \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/lib/clamav /var/log/clamav /run/clamav \
    && chown -R clamav:clamav /var/lib/clamav /var/log/clamav /run/clamav

COPY apps/clamav/clamd.conf /etc/clamav/clamd.conf
COPY apps/clamav/freshclam.conf /etc/clamav/freshclam.conf
COPY apps/clamav/entrypoint.sh /usr/local/bin/clamav-entrypoint
RUN chmod +x /usr/local/bin/clamav-entrypoint

EXPOSE 3310

HEALTHCHECK --interval=30s --timeout=10s --start-period=300s --retries=5 \
    CMD clamdscan --ping 3 --config-file=/etc/clamav/clamd.conf || exit 1

ENTRYPOINT ["/usr/local/bin/clamav-entrypoint"]
CMD ["clamd", "--foreground=true"]
