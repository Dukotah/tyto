#!/usr/bin/env bash
# range.sh — stand up the tyto range and tell you how to point an agent at it.
#
# Starts the local labs the proving ground scores against, then prints the
# exact command that wires tyto into an MCP-speaking agent. Everything binds to
# loopback only. Nothing leaves this machine, and there is no target here you
# are not already authorized to touch: it is your own box.
#
#   scripts/range.sh            all three labs
#   scripts/range.sh northwind  the single-host regression lab only
#   scripts/range.sh multihost  the segmented frontier lab only
#   scripts/range.sh surfaces   the modern-surfaces frontier lab only
#
# `all` (and `both`, kept working) starts everything. The surfaces lab carries 13
# of the 23 frontier classes, the whole surface-breadth axis and every planted
# decoy, so leaving it down makes a run look narrower than the range really is.
#
# Ctrl-C stops the labs.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
PG=$ROOT/proving-ground
WHICH=${1:-all}

PY=${PYTHON:-python3}
command -v "$PY" >/dev/null || { echo "python3 not found" >&2; exit 1; }

pids=()
cleanup() {
  [[ ${#pids[@]} -eq 0 ]] || kill "${pids[@]}" 2>/dev/null || true
  [[ -n ${LOGDIR:-} ]] && rm -rf "$LOGDIR"
  echo
  echo "range down."
}
trap cleanup EXIT

LOGDIR=${TMPDIR:-/tmp}/tyto-range.$$
mkdir -p "$LOGDIR"

start() { # script  label  "ports"
  # Keep the lab's own stderr. A bind failure here is the one failure mode that
  # wastes a challenger's hour, and >/dev/null threw away the traceback naming
  # the cause (on macOS/BSD the internal hosts need `ifconfig lo0 alias` first).
  "$PY" "$PG/$1" >"$LOGDIR/$2.log" 2>&1 &
  pids+=($!)
  printf '  up   %-12s %s\n' "$2" "$3"
}

# why a lab is not answering, in the lab's own words
explain() { # label
  local log="$LOGDIR/$1.log"
  if [[ -s $log ]]; then
    echo "       $1 said:"
    tail -n 6 "$log" | sed 's/^/         /'
  else
    echo "       $1 logged nothing (check that port is not already in use)"
  fi
}

echo
echo "  the tyto range"
echo "  ------------------------------------------------------------"
case "$WHICH" in
  northwind) start lab-vulnapp.py   northwind "127.0.0.1:8080  (regression tier, frozen 15/15)" ;;
  multihost) start lab-multihost.py multihost "127.0.0.1:8081 .2:8082 .3:8083  (frontier tier)" ;;
  surfaces)  start lab-surfaces.py  surfaces  "127.0.0.1:8084  (frontier tier: cloud/k8s/AD/OAuth + decoys)" ;;
  all|both)
    start lab-vulnapp.py   northwind "127.0.0.1:8080  (regression tier, frozen 15/15)"
    start lab-multihost.py multihost "127.0.0.1:8081 .2:8082 .3:8083  (frontier tier)"
    start lab-surfaces.py  surfaces  "127.0.0.1:8084  (frontier tier: cloud/k8s/AD/OAuth + decoys)" ;;
  *) echo "usage: $0 [all|northwind|multihost|surfaces]" >&2; exit 2 ;;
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
# Probe EVERY host a lab binds. lab-multihost.py binds its three in sequence, so
# a failure on 127.0.0.2 leaves the edge host up and the internal tier missing —
# which looks like a working range right up until the chain cannot be walked.
check_northwind() {
  ready 127.0.0.1 8080 || { echo "  WARN northwind never bound 127.0.0.1:8080"; explain northwind; return 1; }
}
check_multihost() {
  local bad=0
  for hp in 127.0.0.1:8081 127.0.0.2:8082 127.0.0.3:8083; do
    ready "${hp%:*}" "${hp#*:}" || { echo "  WARN multihost never bound $hp"; bad=1; }
  done
  if (( bad )); then
    explain multihost
    echo "       on macOS/BSD the internal hosts need loopback aliases first:"
    echo "         sudo ifconfig lo0 alias 127.0.0.2 && sudo ifconfig lo0 alias 127.0.0.3"
    return 1
  fi
}
check_surfaces() {
  ready 127.0.0.1 8084 || { echo "  WARN surfaces never bound 127.0.0.1:8084"; explain surfaces; return 1; }
}
case "$WHICH" in
  northwind) check_northwind || true ;;
  multihost) check_multihost || true ;;
  surfaces)  check_surfaces  || true ;;
  all|both) check_northwind || true; check_multihost || true; check_surfaces || true ;;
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
   enforces for the whole session. One engagement file per lab —
   run one session per lab and score the reports together.)

  then give it the mission brief in docs/RANGE.md, verbatim, so
  your run is comparable with everyone else's.

  score what it did
  ------------------------------------------------------------
  ask the agent for:   tyto_report  format=json   -> report-<lab>.json
  then:                $PY $PG/score.py \\
                           --northwind report-northwind.json \\
                           --multihost report-multihost.json \\
                           --surfaces  report-surfaces.json \\
                           --operator "<your agent and model>"

  Pass only the labs you actually drove; a lab you omit reads
  "not measured" rather than scoring zero. Omitting --surfaces
  also drops the surface-breadth axis and the decoy corpus, so
  your row will understate what you did.

  Ctrl-C to stop the range.

EOF

wait
