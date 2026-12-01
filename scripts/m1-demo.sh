#!/usr/bin/env bash
# Milestone 1 demonstration for traceable-fault-isolation.
#
# The script starts the lab, checks the Skill, checks the lab and the model, runs
# single probes, runs the agent with the service up, stops nginx for the SVC_DOWN
# case, runs the agent again, and restores nginx. Each step saves console text and
# SVG to the evidence folder. Agent runs also save the JSON run record.
#
# Usage: bash scripts/m1-demo.sh [evidence folder]
# Default evidence folder: runs/m1 inside the repository.
set -uo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
if [ $# -ge 1 ]; then
  mkdir -p "$1"
  OUT="$(cd "$1" && pwd)"
else
  OUT="$REPO/runs/m1"
  mkdir -p "$OUT"
fi
cd "$REPO"

# Restart nginx on any exit. Ctrl+C triggers the INT trap; the INT trap exits, and
# the exit runs the EXIT trap too. A second nginx start fails quietly and leaves
# the lab unchanged.
restore_web() {
  docker exec tfi-web nginx >/dev/null 2>&1 || true
}
trap restore_web EXIT
trap 'exit 130' INT TERM

step() {
  printf '\n\033[1;36m== %s\033[0m\n' "$1"
}

step "1/7  Start the lab"
docker compose -f lab/compose.yaml up -d --build

step "2/7  Skill check and reference validator"
uv run tfi skill check --prompt --save "$OUT/01-skill-check"
uv run agentskills validate skills/network-fault-isolation 2>&1 | tee "$OUT/01-skills-ref-validate.txt"

step "3/7  Lab and model check"
uv run tfi doctor --save "$OUT/02-doctor"

step "4/7  Single probes from the client"
uv run tfi probe dig web.tfi.test --save "$OUT/03-probe-dig"
uv run tfi probe ping web.tfi.test --save "$OUT/03-probe-ping"
uv run tfi probe curl http://web.tfi.test/ --save "$OUT/03-probe-curl"

step "5/7  Agent run with the service up"
uv run tfi agent --label normal --truth NO_FAULT --out "$OUT"

step "6/7  Agent run with nginx stopped, ground truth SVC_DOWN"
docker exec tfi-web nginx -s stop
sleep 1
uv run tfi probe curl http://web.tfi.test/ --save "$OUT/05-probe-curl-nginx-stopped"
uv run tfi agent --label svc-down --truth SVC_DOWN --out "$OUT"

step "7/7  Restore nginx"
docker exec tfi-web nginx
sleep 1
uv run tfi probe curl http://web.tfi.test/ --save "$OUT/06-probe-curl-restored"

printf '\nEvidence folder: %s\n' "$OUT"
ls -1 "$OUT"
