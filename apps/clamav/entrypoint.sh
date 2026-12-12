#!/bin/sh
set -e

mkdir -p /var/lib/clamav /var/log/clamav /run/clamav
chown -R clamav:clamav /var/lib/clamav /var/log/clamav /run/clamav
touch /var/log/clamav/clamd.log /var/log/clamav/freshclam.log
chown clamav:clamav /var/log/clamav/clamd.log /var/log/clamav/freshclam.log

tail -F /var/log/clamav/clamd.log 2>/dev/null &

if [ ! -f /var/lib/clamav/daily.cvd ] && [ ! -f /var/lib/clamav/daily.cld ]; then
    echo "[clamav] Base de firmas no encontrada; descargando con freshclam..."
    su -s /bin/sh clamav -c \
        "freshclam --quiet --config-file=/etc/clamav/freshclam.conf" || true
fi

su -s /bin/sh clamav -c \
    'while true; do sleep 21600; freshclam --quiet --config-file=/etc/clamav/freshclam.conf || true; done' &

exec "$@"
