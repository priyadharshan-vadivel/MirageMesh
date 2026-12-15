#!/usr/bin/env bash
# Mirage Mesh Phase II - review demo (M0-M2). Runs from a clean state every time.
# Everything except the Flask web decoy is backend=sim (sandbox files, no root).
#   DEMO_HOME=...      where the demo state/logs/sandbox go (default: ./demo-run)
#   PORT=8080          web decoy port on 127.0.0.1
#   SKIP_TIMER=1       skip the 'run --interval 20' part (saves ~45 s)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEMO_HOME="${DEMO_HOME:-$ROOT/demo-run}"
PORT="${PORT:-8080}"
INTERVAL="${INTERVAL:-20}"
BASE="http://127.0.0.1:$PORT"

if [ -x "$ROOT/.venv/bin/mirage-rotate" ]; then MR_BIN="$ROOT/.venv/bin/mirage-rotate"; else MR_BIN="mirage-rotate"; fi
PY="${PYTHON:-$( [ -x "$ROOT/.venv/bin/python" ] && echo "$ROOT/.venv/bin/python" || echo python3)}"

step() { printf '\n\033[1m===== %s =====\033[0m\n' "$*"; }
run()  { printf '$ %s\n' "$*"; "$@"; }

# ---- clean state -----------------------------------------------------------
rm -rf "$DEMO_HOME"
mkdir -p "$DEMO_HOME"
CFG="$DEMO_HOME/demo.yaml"
cat > "$CFG" <<YAML
home: $DEMO_HOME
backend: sim
rotation:
  interval_seconds: $INTERVAL
  jitter_fraction: 0.05
  retire_grace_seconds: 0      # demo only: retire old decoys right after the switch
web:
  bind: 127.0.0.1
  port: $PORT
  verify_url: $BASE
YAML
MR() { "$MR_BIN" --config "$CFG" "$@"; }
mr() { printf '$ mirage-rotate %s\n' "$*"; MR "$@"; }
field() { MR show "$1" --json | "$PY" -c "import json,sys; print(json.load(sys.stdin)['$2'])"; }
last_event() {
  "$PY" - "$DEMO_HOME/logs/events.jsonl" <<'PY'
import json, sys
lines = open(sys.argv[1]).read().splitlines()
e = json.loads(lines[-1])
print(f"   events.jsonl now has {len(lines)} event(s); newest:")
print("   " + json.dumps({k: e[k] for k in ("layer", "event_type", "severity", "technique_id",
                         "decoy_id", "source_ip")} | {"route": e["details"].get("route"),
                         "retired": e["details"].get("retired")}))
PY
}

# ---- start the real web decoy (Flask) --------------------------------------
if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then
  echo "port $PORT is already in use; set PORT=... and retry" >&2; exit 1
fi
"$MR_BIN" --config "$CFG" serve > "$DEMO_HOME/serve.log" 2>&1 &   # direct child, so the trap can stop it
SERVE_PID=$!
trap 'kill $SERVE_PID 2>/dev/null || true; wait $SERVE_PID 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do curl -s -o /dev/null "$BASE/" && break; sleep 0.1; done
head -1 "$DEMO_HOME/serve.log"

step "0. init: deploy generation 1 of all four layers (make-before-break, self-tested)"
mr init --role edge_web

step "1. status: generation 1, four decoys"
mr status

OLD_ROUTE="$(field software route)"
step "2. visit the decoy page -> an alert is stored in events.jsonl"
run curl -s -o /dev/null -w "   HTTP %{http_code}\n" "$BASE$OLD_ROUTE"
last_event

step "6a. BEFORE rotation: banner, accounts, honeytoken path"
mr show network > "$DEMO_HOME/before_network.txt";  cat "$DEMO_HOME/before_network.txt"
mr show system  > "$DEMO_HOME/before_system.txt";   cat "$DEMO_HOME/before_system.txt"
mr show data    > "$DEMO_HOME/before_data.txt";     cat "$DEMO_HOME/before_data.txt"
OLD_FILE="$(MR show data | awk '/  file /{print $3}')"

step "3. manual rotation -> generation 2"
mr rotate --reason manual
mr status

NEW_ROUTE="$(field software route)"
step "4. OLD route $OLD_ROUTE -> 404, but it still raises an alert"
run curl -s -o /dev/null -w "   HTTP %{http_code}\n" "$BASE$OLD_ROUTE"
last_event

step "5. NEW route $NEW_ROUTE -> 200"
run curl -s -o /dev/null -w "   HTTP %{http_code}\n" "$BASE$NEW_ROUTE"
last_event

step "6b. AFTER rotation: banner, accounts, honeytoken path"
mr show network; mr show system; mr show data
NEW_FILE="$(MR show data | awk '/  file /{print $3}')"
echo
echo "   old honeytoken file: $OLD_FILE -> $( [ -e "$OLD_FILE" ] && echo EXISTS || echo 'gone')"
echo "   new honeytoken file: $NEW_FILE -> $( [ -e "$NEW_FILE" ] && echo exists || echo MISSING)"
echo "   (backend=sim: the honeytoken files are real files inside $DEMO_HOME/sandbox/fs)"

step "alerts so far"
mr events --tail 5

if [ "${SKIP_TIMER:-0}" != "1" ]; then
  step "7. timer rotation: mirage-rotate run --interval $INTERVAL (stops after 2 rotations)"
  mr run --interval "$INTERVAL" --count 2
  mr status
fi

step "rotation log (logs/rotation.jsonl, no secrets)"
"$PY" - "$DEMO_HOME/logs/rotation.jsonl" <<'PY'
import json, sys
for line in open(sys.argv[1]):
    r = json.loads(line)
    if r["action"] in ("init", "rotate"):
        print(f"   {r['ts']} {r['action']:6s} ok={r['ok']} generation={r['generation']} "
              f"reason={r['reason']!r} backend={r['backend']}")
PY
echo
echo "demo finished; files are in $DEMO_HOME"
