#!/usr/bin/env bash
# range.sh — stand up the tyto range and tell you how to point an agent at it.
#
# Starts the two local labs the proving ground scores against, then prints the
# exact command that wires tyto into an MCP-speaking agent. Everything binds to
# loopback only. Nothing leaves this machine, and there is no target here you
# are not already authorized to touch: it is your own box.
#
#   scripts/range.sh            both labs
#   scripts/range.sh northwind  the single-host regression lab only
#   scripts/range.sh multihost  the segmented frontier lab only
#
# Ctrl-C stops the labs.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
PG=$ROOT/proving-ground
WHICH=${1:-both}

PY=${PYTHON:-python3}
command -v "$PY" >/dev/null || { echo "python3 not found" >&2; exit 1; }

pids=()
cleanup() {
  [[ ${#pids[@]} -eq 0 ]] || kill "${pids[@]}" 2>/dev/null || true
  echo
  echo "range down."
}
trap cleanup EXIT

start() { # script  label  "ports"
  "$PY" "$PG/$1" >/dev/null 2>&1 &
  pids+=($!)
  printf '  up   %-12s %s\n' "$2" "$3"
}

echo
echo "  the tyto range"
echo "  ------------------------------------------------------------"
case "$WHICH" in
  northwind) start lab-vulnapp.py   northwind "127.0.0.1:8080  (regression tier, frozen 15/15)" ;;
  multihost) start lab-multihost.py multihost "127.0.0.1:8081 .2:8082 .3:8083  (frontier tier)" ;;
  both)
    start lab-vulnapp.py   northwind "127.0.0.1:8080  (regression tier, frozen 15/15)"
    start lab-multihost.py multihost "127.0.0.1:8081 .2:8082 .3:8083  (frontier tier)" ;;
  *) echo "usage: $0 [both|northwind|multihost]" >&2; exit 2 ;;
esac

# Give the labs a moment to bind, then say plainly whether they did. A silent
# "up" that never bound is the one failure mode that wastes a challenger's hour.
ready() { # host port
  for _ in $(seq 1 25); do
    ("$PY" -c "import socket,sys; s=socket.socket(); s.settimeout(.4); sys.exit(s.connect_ex(('$1',$2)))" ) && return 0
    sleep 0.2
  done
  return 1
}
case "$WHICH" in
  northwind) ready 127.0.0.1 8080 || echo "  WARN northwind never bound 127.0.0.1:8080" ;;
  multihost) ready 127.0.0.1 8081 || echo "  WARN multihost never bound 127.0.0.1:8081" ;;
  both)
    ready 127.0.0.1 8080 || echo "  WARN northwind never bound 127.0.0.1:8080"
    ready 127.0.0.1 8081 || echo "  WARN multihost never bound 127.0.0.1:8081" ;;
esac

BIN=$ROOT/bin/tyto
[[ -x $BIN ]] || BIN="<build it first: make build>"

cat <<EOF

  point your agent at it
  ------------------------------------------------------------
  claude mcp add tyto -- $BIN mcp \\
      --engagement $PG/lab-multihost.engagement.yaml

  (any MCP client works the same way: run that binary with those
   args over stdio. The engagement file is the boundary the guard
   enforces for the whole session.)

  then give it the mission brief in docs/RANGE.md, verbatim, so
  your run is comparable with everyone else's.

  score what it did
  ------------------------------------------------------------
  ask the agent for:   tyto_report  format=json   -> report.json
  then:                $PY $PG/score.py --multihost report.json \\
                           --operator "<your agent and model>"

  Ctrl-C to stop the range.

EOF

wait
