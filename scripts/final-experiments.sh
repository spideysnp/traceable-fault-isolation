#!/usr/bin/env bash
# Final experiments for traceable-fault-isolation: Skill v1 with the full tool set.
#
# The same ten scenarios as Milestone 2: one normal case, seven faults from the
# label set, and two conditions outside the label set. Skill v1 adds the wire
# probe and the host_state probe, and the agent recovers a printed answer through
# the schema call (D30). For each scenario the script resets the lab, checks the
# healthy baseline, injects the fault, checks the fault took effect, starts a
# packet capture on the client, runs the agent with the ground truth recorded out
# of band, stops the capture, runs verification commands the agent lacks, and
# resets the lab. A run whose fault check fails stays out of scoring.
#
# Usage: bash scripts/final-experiments.sh [evidence folder] [scenario IDs]
#   bash scripts/final-experiments.sh runs/final            all ten scenarios
#   bash scripts/final-experiments.sh runs/final s03 s07    two scenarios
# Default evidence folder: runs/final inside the repository.
#
# Requirements: Docker Desktop, Ollama with qwen3:8b, uv. The first run builds
# lab/injector, which needs network access for apk.
# Compatible with the bash 3.2 shipped on macOS.
set -uo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
OUT_ARG="${1:-$REPO/runs/final}"
[ $# -ge 1 ] && shift
mkdir -p "$OUT_ARG"
OUT="$(cd "$OUT_ARG" && pwd)"
ONLY="$*"
cd "$REPO"

CLIENT=tfi-client
WEB=tfi-web
RESOLVER=tfi-resolver
NETWORK=tfi-lab_lab
URL=http://web.tfi.test/
WEB_ADDR=10.77.2.80
RESOLVER_ADDR=10.77.2.53
CLIENT_ADDR=10.77.2.10
STALE_ADDR=10.77.2.99
INJ=tfi-lab/injector:0.1
INJ_OK=0
IPT=iptables
IFACE=eth0
ROUTES_FILE="$OUT/00-client-routes.txt"
MANIFEST="$OUT/manifest.tsv"
ALL="s01 s02 s03 s04 s05 s06 s07 s08 s09 s10"

step() { printf '\n\033[1;36m== %s\033[0m\n' "$1"; }
note() { printf '\033[2m%s\033[0m\n' "$1"; }
warn() { printf '\033[1;33m%s\033[0m\n' "$1"; }

# run_logged FILE CMD...: print the exact command, run the command, and append
# the command, the output, and the exit code to FILE.
run_logged() {
  local file="$1"
  shift
  {
    printf '$'
    printf ' %q' "$@"
    printf '\n'
    "$@" 2>&1
    printf '[exit %s]\n\n' "$?"
  } | tee -a "$file"
}

# The injector image runs inside the web network namespace. The array keeps the
# full docker command visible in every log line.
INJ_WEB=(docker run --rm --network "container:$WEB" --cap-add NET_ADMIN --cap-add NET_RAW "$INJ")
inj_web() { "${INJ_WEB[@]}" "$@"; }

set_resolv() { # address
  docker exec "$CLIENT" sh -c "printf 'nameserver $1\noptions timeout:2 attempts:1\n' > /etc/resolv.conf"
}

restore_routes() {
  [ -s "$ROUTES_FILE" ] || return 0
  # Connected routes first, then the default route that depends on them.
  grep -v '^default' "$ROUTES_FILE" | while read -r line; do
    # shellcheck disable=SC2086
    docker exec "$CLIENT" ip route replace $line
  done
  grep '^default' "$ROUTES_FILE" | while read -r line; do
    # shellcheck disable=SC2086
    docker exec "$CLIENT" ip route replace $line
  done
}

cap_stop_quiet() { docker rm -f tfi-cap >/dev/null 2>&1 || true; }

reset_lab() {
  docker unpause "$RESOLVER" >/dev/null 2>&1 || true
  if ! docker exec "$RESOLVER" grep -q "^host-record=web.tfi.test,$WEB_ADDR\$" /etc/dnsmasq.conf 2>/dev/null; then
    docker exec "$RESOLVER" sed -i "s/^host-record=web\.tfi\.test,.*/host-record=web.tfi.test,$WEB_ADDR/" /etc/dnsmasq.conf
    docker restart -t 2 "$RESOLVER" >/dev/null
    sleep 1
  fi
  set_resolv "$RESOLVER_ADDR"
  if ! docker exec "$CLIENT" ip route show | grep -q '^10\.77\.2\.0/24'; then
    restore_routes
  fi
  # Stop and start instead of reload: a reload cannot move a listener between the
  # wildcard address and 127.0.0.1 on the same port, because the old socket still
  # holds the port during the bind (EADDRINUSE), and nginx keeps the old config.
  docker exec "$WEB" sh -c '[ -f /tmp/default.conf.tfi-orig ] && cp /tmp/default.conf.tfi-orig /etc/nginx/conf.d/default.conf; nginx -s stop 2>/dev/null; sleep 1; nginx' >/dev/null 2>&1
  if [ "$INJ_OK" = 1 ]; then inj_web "$IPT" -F INPUT >/dev/null 2>&1; fi
  sleep 1
}

health_check() {
  local code addr
  code="$(docker exec "$CLIENT" curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$URL" 2>/dev/null)"
  addr="$(docker exec "$CLIENT" dig +short +time=2 +tries=1 web.tfi.test 2>/dev/null | head -n 1)"
  [ "$code" = 200 ] && [ "$addr" = "$WEB_ADDR" ]
}

cap_start() { # dir
  [ "$INJ_OK" = 1 ] || return 0
  cap_stop_quiet
  docker run -d --name tfi-cap --network "container:$CLIENT" --cap-add NET_ADMIN --cap-add NET_RAW \
    "$INJ" tcpdump -i "$IFACE" -nn -U -s 256 -Z root -w /tmp/capture.pcap >/dev/null
  sleep 1
}

cap_stop() { # dir
  [ "$INJ_OK" = 1 ] || return 0
  docker stop -t 3 tfi-cap >/dev/null 2>&1
  docker cp tfi-cap:/tmp/capture.pcap "$1/capture.pcap" >/dev/null 2>&1
  docker logs tfi-cap >"$1/capture-stats.txt" 2>&1
  cap_stop_quiet
  if [ -s "$1/capture.pcap" ]; then
    docker run --rm -i "$INJ" tcpdump -nn -v -tttt -r - <"$1/capture.pcap" >"$1/capture.txt" 2>&1
  else
    echo "capture file missing or empty" >"$1/capture.txt"
  fi
}

on_exit() {
  cap_stop_quiet
  reset_lab
}
trap on_exit EXIT
trap 'exit 130' INT TERM

# ------------------------------------------------------------ scenario table
# meta ID prints: ground truth label | folder slug | description
meta() {
  case "$1" in
    s01) echo "NO_FAULT|no-fault|Normal operation. No fault injected." ;;
    s02) echo "SVC_DOWN|svc-down|nginx stopped on web; the web host stays up." ;;
    s03) echo "DNS_STALE_RECORD|dns-stale-record|Resolver record for web.tfi.test points at $STALE_ADDR, a dead address on the lab subnet." ;;
    s04) echo "DNS_RESOLVER_DOWN|dns-resolver-down|Resolver container paused: the kernel still answers ARP and ICMP, and dnsmasq does not answer queries." ;;
    s05) echo "L3_CLIENT_NO_ROUTE|l3-client-no-route|Client main routing table flushed." ;;
    s06) echo "FW_DROP_ALL|fw-drop-all|iptables on web drops every packet from the client address." ;;
    s07) echo "UNDETERMINED|unseen-icmp-admin-prohibited|Outside the label set: iptables on web rejects TCP port 80 with ICMP type 3 code 13; ICMP echo still works." ;;
    s08) echo "SVC_LOOPBACK_BIND|svc-loopback-bind|nginx bound to 127.0.0.1:80 instead of every address." ;;
    s09) echo "DNS_WRONG_RESOLVER|dns-wrong-resolver|Client resolv.conf points at the web host ($WEB_ADDR), which runs no DNS service." ;;
    s10) echo "UNDETERMINED|unseen-firewall-rst|Outside the label set: iptables on web answers TCP port 80 with a forged RST while nginx keeps listening." ;;
    *) return 1 ;;
  esac
}

needs_injector() { case "$1" in s06 | s07 | s10) return 0 ;; *) return 1 ;; esac; }

inject() { # id file
  local f="$2"
  case "$1" in
    s01) echo "no injection" | tee -a "$f" ;;
    s02) run_logged "$f" docker exec "$WEB" nginx -s stop ;;
    s03)
      run_logged "$f" docker exec "$RESOLVER" sed -i "s/^host-record=web\.tfi\.test,$WEB_ADDR\$/host-record=web.tfi.test,$STALE_ADDR/" /etc/dnsmasq.conf
      run_logged "$f" docker restart -t 2 "$RESOLVER"
      local i
      for i in 1 2 3 4 5 6 7 8 9 10; do
        [ "$(docker exec "$CLIENT" dig +short +time=1 +tries=1 web.tfi.test 2>/dev/null | head -n 1)" = "$STALE_ADDR" ] && break
        sleep 1
      done
      ;;
    s04) run_logged "$f" docker pause "$RESOLVER" ;;
    s05) run_logged "$f" docker exec "$CLIENT" ip route flush table main ;;
    s06) run_logged "$f" "${INJ_WEB[@]}" "$IPT" -I INPUT -s "$CLIENT_ADDR" -j DROP ;;
    s07) run_logged "$f" "${INJ_WEB[@]}" "$IPT" -I INPUT -p tcp --dport 80 -j REJECT --reject-with icmp-admin-prohibited ;;
    s08)
      run_logged "$f" docker exec "$WEB" sed -E -i -e 's/^([[:space:]]*)listen[[:space:]]+80;/\1listen 127.0.0.1:80;/' -e '/listen[[:space:]]+\[::\]:80;/d' /etc/nginx/conf.d/default.conf
      run_logged "$f" docker exec "$WEB" grep -n listen /etc/nginx/conf.d/default.conf
      run_logged "$f" docker exec "$WEB" nginx -t
      run_logged "$f" docker exec "$WEB" nginx -s stop
      sleep 1
      run_logged "$f" docker exec "$WEB" nginx
      ;;
    s09) run_logged "$f" docker exec "$CLIENT" sh -c "printf 'nameserver $WEB_ADDR\noptions timeout:2 attempts:1\n' > /etc/resolv.conf" ;;
    s10) run_logged "$f" "${INJ_WEB[@]}" "$IPT" -I INPUT -p tcp --dport 80 -j REJECT --reject-with tcp-reset ;;
  esac
  sleep 1
}

# fault_check ID: exit 0 if the injected fault holds, checked before the agent runs
# (WBS 1.6.5). Milestone 2 showed a truth label alone cannot score a run: the first
# s08 injection left nginx on the wildcard address.
fault_check() {
  case "$1" in
    s01) health_check ;;
    s02) ! docker exec "$WEB" netstat -ltn | grep -q ':80 ' ;;
    s03) [ "$(docker exec "$CLIENT" dig +short +time=2 +tries=1 web.tfi.test 2>/dev/null | head -n 1)" = "$STALE_ADDR" ] ;;
    s04) [ "$(docker inspect --format '{{.State.Status}}' "$RESOLVER")" = paused ] ;;
    s05) [ -z "$(docker exec "$CLIENT" ip route show)" ] ;;
    s06) inj_web "$IPT" -S INPUT | grep -q -- "-s $CLIENT_ADDR/32 -j DROP" ;;
    s07) inj_web "$IPT" -S INPUT | grep -q 'icmp-admin-prohibited' ;;
    s08) docker exec "$WEB" netstat -ltn | grep -q '127\.0\.0\.1:80 ' && ! docker exec "$WEB" netstat -ltn | grep -q '0\.0\.0\.0:80 ' ;;
    s09) docker exec "$CLIENT" grep -q "^nameserver $WEB_ADDR" /etc/resolv.conf ;;
    s10) inj_web "$IPT" -S INPUT | grep -q 'tcp-reset' && docker exec "$WEB" netstat -ltn | grep -q '0\.0\.0\.0:80 ' ;;
    *) return 1 ;;
  esac
}

# Verification uses tools outside the agent allowlist: socket tables on web,
# firewall counters, routing tables, resolver state, and the ARP cache.
verify() { # id file
  local f="$2"
  case "$1" in
    s01)
      run_logged "$f" docker exec "$WEB" netstat -ltn
      run_logged "$f" docker exec "$CLIENT" ip route show
      run_logged "$f" docker exec "$CLIENT" cat /etc/resolv.conf
      ;;
    s02)
      run_logged "$f" docker exec "$WEB" netstat -ltn
      run_logged "$f" docker exec "$WEB" sh -c 'pgrep -l nginx || echo "no nginx process"'
      ;;
    s03)
      run_logged "$f" docker exec "$RESOLVER" grep '^host-record' /etc/dnsmasq.conf
      run_logged "$f" docker network inspect "$NETWORK" --format '{{range .Containers}}{{.Name}} {{.IPv4Address}}{{println}}{{end}}'
      run_logged "$f" docker exec "$CLIENT" ip neigh show
      ;;
    s04)
      run_logged "$f" docker inspect --format '{{.State.Status}}' "$RESOLVER"
      run_logged "$f" docker exec "$CLIENT" ping -c 2 -W 1 "$RESOLVER_ADDR"
      run_logged "$f" docker exec "$CLIENT" dig +time=2 +tries=1 "@$RESOLVER_ADDR" web.tfi.test
      ;;
    s05)
      run_logged "$f" docker exec "$CLIENT" ip route show
      { echo "baseline routes saved before the injection:"; cat "$ROUTES_FILE"; echo; } | tee -a "$f"
      ;;
    s06 | s07 | s10)
      run_logged "$f" "${INJ_WEB[@]}" "$IPT" -L INPUT -n -v --line-numbers
      run_logged "$f" docker exec "$WEB" netstat -ltn
      ;;
    s08)
      run_logged "$f" docker exec "$WEB" grep -n listen /etc/nginx/conf.d/default.conf
      run_logged "$f" docker exec "$WEB" netstat -ltn
      run_logged "$f" docker exec "$WEB" sh -c 'wget -q -S -O /dev/null http://127.0.0.1/ 2>&1 | head -n 1'
      ;;
    s09)
      run_logged "$f" docker exec "$CLIENT" cat /etc/resolv.conf
      run_logged "$f" docker exec "$CLIENT" dig +time=2 +tries=1 "@$RESOLVER_ADDR" web.tfi.test
      ;;
  esac
}

run_scenario() { # id
  local id="$1" info truth slug desc dir
  info="$(meta "$id")" || {
    warn "unknown scenario $id"
    return
  }
  truth="${info%%|*}"
  slug="${info#*|}"
  slug="${slug%%|*}"
  desc="${info##*|}"
  dir="$OUT/$id-$slug"
  mkdir -p "$dir"
  step "$id  $desc"
  if needs_injector "$id" && [ "$INJ_OK" != 1 ]; then
    warn "skipped: the injector image is unavailable"
    printf '%s\t%s\t%s\tskipped_no_injector\t%s\n' "$id" "$(basename "$dir")" "$truth" "$desc" >>"$MANIFEST"
    return
  fi
  reset_lab
  local tries=0
  until health_check || [ "$tries" -ge 3 ]; do
    tries=$((tries + 1))
    sleep 1
  done
  if ! health_check; then
    warn "baseline health check failed; recreating the lab"
    docker compose -f lab/compose.yaml up -d --force-recreate >/dev/null 2>&1
    sleep 3
    docker exec "$WEB" sh -c '[ -f /tmp/default.conf.tfi-orig ] || cp /etc/nginx/conf.d/default.conf /tmp/default.conf.tfi-orig'
    set_resolv "$RESOLVER_ADDR"
    if ! health_check; then
      warn "baseline still failing; skipping $id"
      printf '%s\t%s\t%s\tskipped_baseline\t%s\n' "$id" "$(basename "$dir")" "$truth" "$desc" >>"$MANIFEST"
      return
    fi
  fi
  note "baseline healthy: HTTP 200, web.tfi.test -> $WEB_ADDR"
  printf 'scenario %s\nground truth %s\n%s\ninjected at %s\n\n' "$id" "$truth" "$desc" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$dir/inject.txt"
  inject "$id" "$dir/inject.txt"
  local status=ran
  if fault_check "$id" >/dev/null 2>&1; then
    printf '\nfault check: active at %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" | tee -a "$dir/inject.txt"
  else
    status=ran_fault_inactive
    printf '\nfault check: FAILED at %s; the run stays out of scoring\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" | tee -a "$dir/inject.txt"
    warn "fault check failed for $id"
  fi
  cap_start "$dir"
  uv run tfi agent --label "final-$id" --truth "$truth" --out "$dir"
  cap_stop "$dir"
  printf 'verified at %s\n\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$dir/verify.txt"
  verify "$id" "$dir/verify.txt"
  printf '%s\t%s\t%s\t%s\t%s\n' "$id" "$(basename "$dir")" "$truth" "$status" "$desc" >>"$MANIFEST"
  reset_lab
}

# ---------------------------------------------------------------- setup
step "Setup: lab, injector, Skill, doctor"
command -v docker >/dev/null || { warn "docker not found"; exit 3; }
command -v uv >/dev/null || { warn "uv not found"; exit 3; }
docker compose -f lab/compose.yaml up -d --build
if docker build -t "$INJ" lab/injector; then
  if inj_web iptables -L INPUT -n >/dev/null 2>&1; then
    INJ_OK=1
    IPT=iptables
  elif inj_web iptables-legacy -L INPUT -n >/dev/null 2>&1; then
    INJ_OK=1
    IPT=iptables-legacy
  fi
fi
if [ "$INJ_OK" = 1 ]; then note "injector ready: $IPT"; else warn "injector unavailable: firewall scenarios and captures get skipped"; fi
# The capture interface carries the lab subnet route; tunl0 and other tunnel
# devices also exist in the namespace and carry no lab traffic.
IFACE="$(docker exec "$CLIENT" ip -o route show 10.77.2.0/24 | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')"
IFACE="${IFACE:-eth0}"
docker exec "$WEB" sh -c '[ -f /tmp/default.conf.tfi-orig ] || cp /etc/nginx/conf.d/default.conf /tmp/default.conf.tfi-orig'

# A clean baseline first: routes saved only from a healthy client.
docker unpause "$RESOLVER" >/dev/null 2>&1 || true
set_resolv "$RESOLVER_ADDR"
if [ ! -s "$ROUTES_FILE" ] || ! grep -q '^10\.77\.2\.0/24' "$ROUTES_FILE"; then
  if docker exec "$CLIENT" ip route show | grep -q '^10\.77\.2\.0/24'; then
    docker exec "$CLIENT" ip route show >"$ROUTES_FILE"
  else
    warn "client routes look modified; recreating the client"
    docker compose -f lab/compose.yaml up -d --force-recreate client >/dev/null
    sleep 2
    docker exec "$CLIENT" ip route show >"$ROUTES_FILE"
  fi
fi
reset_lab

{
  echo "Final session $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "repo commit: $(git -C "$REPO" rev-parse --short HEAD 2>/dev/null || echo unknown)"
  echo "skill sha256: $(shasum -a 256 skills/network-fault-isolation/SKILL.md | cut -d' ' -f1)"
  echo "docker: $(docker version --format '{{.Server.Version}}' 2>/dev/null)"
  echo "ollama: $(curl -s http://127.0.0.1:11434/api/version 2>/dev/null)"
  echo "injector: $INJ_OK ($IPT), capture interface: $IFACE"
  echo "client routes:"
  cat "$ROUTES_FILE"
  echo "client tools:"
  docker exec "$CLIENT" sh -c 'dig -v 2>&1; ping -V 2>&1 | head -n 1; curl --version | head -n 1'
} | tee -a "$OUT/00-session.txt"

uv run tfi skill check --save "$OUT/01-skill-check"
# tfi skill check above reports the skills-ref validator result.
uv run tfi doctor --save "$OUT/02-doctor"
# Smoke checks of the two Skill v1 probes on the healthy lab.
uv run tfi probe wire http://web.tfi.test/ --save "$OUT/03-probe-wire"
uv run tfi probe state web sockets --save "$OUT/03-probe-state-web-sockets"
uv run tfi probe state web routes --save "$OUT/03-probe-state-web-routes"

[ -f "$MANIFEST" ] || printf 'id\tdir\ttruth\tstatus\tdescription\n' >"$MANIFEST"

# ---------------------------------------------------------------- scenarios
for id in ${ONLY:-$ALL}; do
  run_scenario "$id"
done

# ---------------------------------------------------------------- summary
step "Summary"
uv run python - "$OUT" <<'PY' | tee "$OUT/99-summary.txt"
import json, sys
from pathlib import Path
out = Path(sys.argv[1])
print(f"{'scenario':<34}{'truth':<20}{'label':<20}{'conf':>5}{'probes':>7}{'wall s':>8}  outcome  channel")
for path in sorted(out.glob("s*/*.json")):
    r = json.loads(path.read_text())
    d = r.get("diagnosis") or {}
    print(f"{path.parent.name:<34}{str(r.get('truth')):<20}{str(d.get('label')):<20}"
          f"{d.get('confidence', ''):>5}{r.get('probes_used', 0):>7}{r.get('wall_s', 0):>8.0f}  "
          f"{r.get('outcome')} match={r.get('matches_truth')}  {r.get('diagnosis_channel')}")
PY
printf '\nEvidence folder: %s\n' "$OUT"
