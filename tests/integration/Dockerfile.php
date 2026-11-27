# PHP sensor image for the integration stack.
#
# Mirrors the real install: the sensor is prepended to every request through
# php.ini, and the agent URL/token come from the environment.
FROM php:8.3-cli

ENV PILLAR_AGENT_URL=http://agent:8411 \
    PILLAR_WAF_MODE=block \
    PILLAR_WAF_LOG=/var/log/pillar/waf.jsonl

# The sensor is a single file with no composer dependencies.
COPY waf/php-sensor/pillar-sensor.php /srv/pillar-sensor.php
COPY tests/integration/php/php.ini /usr/local/etc/php/conf.d/zz-pillar.ini
COPY tests/integration/php/router.php /srv/router.php
COPY tests/integration/docker/php-entrypoint.sh /usr/local/bin/php-entrypoint.sh

RUN chmod 0755 /usr/local/bin/php-entrypoint.sh \
    && mkdir -p /var/log/pillar \
    && php -l /srv/pillar-sensor.php

EXPOSE 8080 8081

ENTRYPOINT ["/usr/local/bin/php-entrypoint.sh"]
