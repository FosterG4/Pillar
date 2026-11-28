#!/bin/sh
# Start the Pillar agent, plus the /api/v1 + /waf/event shim it needs.
set -eu

STATE_DIR=${PILLAR_STATE_DIR:-/var/lib/pillar}
mkdir -p "$STATE_DIR" /var/log/pillar

# Seed the fake cPanel /home tree once so `docker compose up` alone is enough
# to exercise the scanner. The volume is shared with the PHP container.
if [ ! -d /home/alice/public_html ]; then
    echo "agent-entrypoint: seeding /home from /fixtures/cpanel_tree" >&2
    mkdir -p /home
    cp -a /fixtures/cpanel_tree/. /home/
fi

# The mock hub serves plain HTTP on the compose network, so there is no TLS CA
# to wait for. (The old mock abuse.ch feed server needed one because the feed
# clients hard-coded https:// URLs; that whole path is gone with standalone
# mode, and the client now talks only to the hub.)

# The sensor calls the agent under /api/v1 and reports blocks to /waf/event;
# neither exists in the agent yet. The shim bridges both and writes the events
# into the agent's own findings database.
python /src/agent_shim.py \
    --listen "0.0.0.0:${PILLAR_IT_SHIM_PORT:-8411}" \
    --upstream "http://127.0.0.1:8410" \
    --db "$STATE_DIR/pillar.db" \
    --events /var/log/pillar/agent-waf-events.jsonl &

exec uvicorn pillar.api.app:app --host 0.0.0.0 --port 8410
