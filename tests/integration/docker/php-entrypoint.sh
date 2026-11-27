#!/bin/sh
# Serve the fake cPanel web root twice: block mode on 8080, monitor on 8081.
set -eu

DOCROOT=${PILLAR_DOCROOT:-/home/alice/public_html}
mkdir -p /var/log/pillar

# The agent seeds the shared /home volume; wait for the docroot so `php -S`
# does not exit on a missing directory.
i=0
while [ ! -d "$DOCROOT" ]; do
    i=$((i + 1))
    if [ "$i" -gt 120 ]; then
        echo "php-entrypoint: docroot $DOCROOT never appeared" >&2
        exit 1
    fi
    sleep 1
done

PILLAR_WAF_MODE=block \
PILLAR_WAF_LOG=/var/log/pillar/waf-block.jsonl \
    php -S 0.0.0.0:8080 -t "$DOCROOT" /srv/router.php &

PILLAR_WAF_MODE=monitor \
PILLAR_WAF_LOG=/var/log/pillar/waf-monitor.jsonl \
    php -S 0.0.0.0:8081 -t "$DOCROOT" /srv/router.php &

wait
