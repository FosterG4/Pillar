#!/bin/sh
# Generate the mock feed TLS material, then serve the canned feeds.
#
# The agent's intel clients hard-code the abuse.ch hostnames, so the feeds
# container is reachable under those names (Docker network aliases) and must
# speak TLS on 443. A throwaway CA is generated into the shared `certs` volume;
# the agent trusts it through SSL_CERT_FILE.
set -eu

CERT_DIR=${CERT_DIR:-/certs}
mkdir -p "$CERT_DIR"

if [ ! -f "$CERT_DIR/mock-ca.pem" ]; then
    echo "feeds-entrypoint: generating mock CA" >&2
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
        -subj "/CN=Pillar Integration Mock Feed CA" \
        -keyout "$CERT_DIR/mock-ca.key" -out "$CERT_DIR/mock-ca.pem" 2>/dev/null
fi

if [ ! -f "$CERT_DIR/feeds.pem" ]; then
    echo "feeds-entrypoint: issuing feed server certificate" >&2
    openssl req -newkey rsa:2048 -nodes -subj "/CN=feeds" \
        -keyout "$CERT_DIR/feeds.key" -out "$CERT_DIR/feeds.csr" 2>/dev/null
    cat > "$CERT_DIR/feeds.ext" <<'EOF'
subjectAltName=DNS:feeds,DNS:localhost,DNS:mb-api.abuse.ch,DNS:yaraify.abuse.ch,DNS:urlhaus-api.abuse.ch,IP:127.0.0.1
extendedKeyUsage=serverAuth
basicConstraints=CA:FALSE
EOF
    openssl x509 -req -in "$CERT_DIR/feeds.csr" \
        -CA "$CERT_DIR/mock-ca.pem" -CAkey "$CERT_DIR/mock-ca.key" -CAcreateserial \
        -days 2 -extfile "$CERT_DIR/feeds.ext" -out "$CERT_DIR/feeds.pem" 2>/dev/null
fi

chmod 0644 "$CERT_DIR/mock-ca.pem" "$CERT_DIR/feeds.pem"

exec python /app/mock_feed_server.py \
    --host 0.0.0.0 \
    --port 9000 \
    --tls-port 443 \
    --tls-cert "$CERT_DIR/feeds.pem" \
    --tls-key "$CERT_DIR/feeds.key"
