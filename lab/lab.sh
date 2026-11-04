#!/usr/bin/env bash
# vf lab: one command to start, check and stop the lab.
#
#   ./lab/lab.sh up             twins in Docker (vulnerable :8081, fixed :8082)
#   ./lab/lab.sh up --native    twins as local processes (no Docker needed)
#   ./lab/lab.sh up --all       twins + Juice Shop (:3000), VAmPI (:5000), crAPI (:8888, mail :8025)
#   ./lab/lab.sh status         health of everything that should be running
#   ./lab/lab.sh reset          reseed both twins
#   ./lab/lab.sh test           twin checks: fix points, per-scenario behavior, differential test
#   ./lab/lab.sh prepare        lab signing key, signed scopes for both twins, lab vault (lab/.data)
#   ./lab/lab.sh exit-gate      run the vf suite against both running twins and compare with ground truth
#   ./lab/lab.sh down           stop everything this script started
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAB="$ROOT/lab"
DATA="$LAB/.data"
CRAPI_TAG="v1.1.6"                         # crAPI compose file is fetched at this git tag
CRAPI_VERSION="${CRAPI_VERSION:-latest}"   # crAPI image tag; set to a pinned tag you've checked on Docker Hub
mkdir -p "$DATA"

say() { printf '\033[1m%s\033[0m\n' "$*"; }
need() { command -v "$1" >/dev/null 2>&1 || { echo "needs $1" >&2; exit 2; }; }

wait_for() { # url, name
  for _ in $(seq 1 60); do
    if curl -fsS --max-time 2 "$1" >/dev/null 2>&1; then echo "  up: $2 ($1)"; return 0; fi
    sleep 1
  done
  echo "  NOT UP: $2 ($1)" >&2; return 1
}

up_native() {
  need cargo
  say "building twinlab"
  (cd "$ROOT" && cargo build --release -q -p twinlab)
  for v in vulnerable fixed; do
    local port=8081; [[ $v == fixed ]] && port=8082
    if [[ -f "$DATA/twinlab-$v.pid" ]] && kill -0 "$(cat "$DATA/twinlab-$v.pid")" 2>/dev/null; then
      echo "  already running: $v"; continue
    fi
    nohup "$ROOT/target/release/twinlab" --variant "$v" --port "$port" >"$DATA/twinlab-$v.log" 2>&1 &
    echo $! >"$DATA/twinlab-$v.pid"
  done
}

fetch_crapi() {
  if [[ ! -f "$DATA/crapi/deploy/docker/docker-compose.yml" ]]; then
    say "fetching crAPI compose file at $CRAPI_TAG"
    rm -rf "$DATA/crapi"
    git clone -q --depth 1 --branch "$CRAPI_TAG" --filter=blob:none --sparse https://github.com/OWASP/crAPI.git "$DATA/crapi"
    git -C "$DATA/crapi" sparse-checkout set deploy/docker
  fi
}

cmd_up() {
  local mode=docker all=0
  for a in "$@"; do
    case $a in --native) mode=native ;; --all) all=1 ;; *) echo "unknown flag $a" >&2; exit 2 ;; esac
  done
  if [[ $mode == native ]]; then
    [[ $all == 1 ]] && { echo "--all needs Docker" >&2; exit 2; }
    up_native
  else
    need docker
    say "starting twins (docker compose)"
    local profile=(); [[ $all == 1 ]] && profile=(--profile third-party)
    docker compose -f "$LAB/compose.yaml" "${profile[@]}" up -d --build
    if [[ $all == 1 ]]; then
      fetch_crapi
      say "starting crAPI (images: $CRAPI_VERSION)"
      (cd "$DATA/crapi/deploy/docker" && VERSION="$CRAPI_VERSION" LISTEN_IP=127.0.0.1 docker compose -p vf-crapi up -d)
    fi
  fi
  echo "$mode" >"$DATA/mode"; echo "$all" >"$DATA/all"
  cmd_status
}

cmd_status() {
  say "lab status"
  local ok=0
  wait_for http://127.0.0.1:8081/lab/health "twinlab vulnerable" || ok=1
  wait_for http://127.0.0.1:8082/lab/health "twinlab fixed" || ok=1
  if [[ "$(cat "$DATA/all" 2>/dev/null || echo 0)" == 1 ]]; then
    wait_for http://127.0.0.1:3000/ "Juice Shop" || ok=1
    wait_for http://127.0.0.1:5000/ "VAmPI" || ok=1
    wait_for http://127.0.0.1:8888/ "crAPI" || ok=1
  fi
  return $ok
}

cmd_reset() {
  for p in 8081 8082; do curl -fsS -X POST "http://127.0.0.1:$p/lab/reset" && echo "  reset :$p"; done
}

cmd_down() {
  local mode; mode="$(cat "$DATA/mode" 2>/dev/null || echo docker)"
  if [[ $mode == native ]]; then
    for v in vulnerable fixed; do
      [[ -f "$DATA/twinlab-$v.pid" ]] && kill "$(cat "$DATA/twinlab-$v.pid")" 2>/dev/null || true
      rm -f "$DATA/twinlab-$v.pid"
    done
  else
    docker compose -f "$LAB/compose.yaml" --profile third-party down
    [[ -d "$DATA/crapi/deploy/docker" ]] && (cd "$DATA/crapi/deploy/docker" && docker compose -p vf-crapi down) || true
  fi
  rm -f "$DATA/mode" "$DATA/all"
  say "lab stopped"
}

cmd_test() {
  (cd "$ROOT" && cargo test -p twinlab)
}

VF="$ROOT/target/release/vf"
SUITE="$LAB/twinlab/vf-tests"

cmd_prepare() {
  need cargo
  say "building vf"
  (cd "$ROOT" && cargo build --release -q -p vf-cli)
  if [[ ! -f "$DATA/signing.key" ]]; then
    "$VF" scope keygen --out "$DATA/signing.key" | tail -1 | awk '{print $NF}' >"$DATA/trusted"
  fi
  # Scopes for both twins, from the suite scope (written for the vulnerable twin on :8081).
  cp "$SUITE/scope.toml" "$DATA/scope.vulnerable.toml"
  sed -e 's/twinlab-vuln/twinlab-fixed/g' -e 's/:8081/:8082/g' "$SUITE/scope.toml" >"$DATA/scope.fixed.toml"
  for t in vulnerable fixed; do
    rm -f "$DATA/scope.$t.toml.sig"
    "$VF" scope sign "$DATA/scope.$t.toml" --key "$DATA/signing.key" >/dev/null
    "$VF" scope verify "$DATA/scope.$t.toml" --trusted "$DATA/trusted" | sed 's/^/  /'
  done
  # Lab tokens aren't secrets, but they still live outside the repo, in a vault file.
  {
    echo 'format = "vf.vault/1"'
    for id in twinlab-vuln twinlab-fixed; do
      for p in A_owner A_admin A_member A_member2 B_owner C_owner C_member; do
        printf '[credential."vf://%s/%s"]\nbearer = "lab-%s"\n' "$id" "$p" "$p"
      done
      # B_member logs in through the Session Keeper: a username and password, not a token.
      printf '[credential."vf://%s/B_member"]\nusername = "B_member"\npassword = "pw-B_member"\n' "$id"
      printf '[credential."vf://%s/A_key_by_owner"]\nbearer = "vfk_seed_a_owner_minted_member"\n' "$id"
    done
  } >"$DATA/lab.vault.toml"
  chmod 600 "$DATA/lab.vault.toml" "$DATA/signing.key"
  echo "  vault: $DATA/lab.vault.toml"
}

cmd_exit_gate() {
  cmd_prepare # always: rebuild vf, re-sign the scopes and rewrite the vault from the current suite
  cmd_status >/dev/null || { echo "start the lab first: ./lab/lab.sh up" >&2; exit 2; }
  cmd_reset >/dev/null
  mkdir -p "$DATA/ledgers" "$DATA/pcf"
  local ts rc=0; ts="$(date -u +%Y%m%dT%H%M%SZ)"
  # The knowledge base, from the sources committed in lab/kb: findings are classified with it.
  "$VF" kb build --from "$LAB/kb" --out "$DATA/kb.sqlite" | head -1 | sed 's/^/  kb /'
  for t in vulnerable fixed; do
    say "exit gate: $t twin"
    "$VF" suite "$SUITE" --scope "$DATA/scope.$t.toml" --trusted "$DATA/trusted" --vault "$DATA/lab.vault.toml" \
      --approve lab --ground-truth "$LAB/twinlab/ground_truth.toml" --twin "$t" \
      --ledger "$DATA/ledgers/$t-$ts.jsonl" --episodes "$DATA/episodes.jsonl" \
      --pcf-dir "$DATA/pcf/$t-$ts" --sign-key "$DATA/signing.key" \
      --kb "$DATA/kb.sqlite" --coverage "$DATA/coverage-$t-$ts.md" || rc=1
  done
  # Version-based exposure: listed in its own section, never a finding.
  "$VF" exposure static:/app.js --scope "$DATA/scope.vulnerable.toml" --trusted "$DATA/trusted" \
    --vault "$DATA/lab.vault.toml" --kb "$DATA/kb.sqlite" --ledger "$DATA/ledgers/exposure-$ts.jsonl" \
    --episodes "$DATA/episodes.jsonl" --out "$DATA/exposure-$ts.md" | head -1 | sed 's/^/  /' || rc=1
  # Phase 3: the same bugs with no hand-written test. vf replays benign usage, builds the Access Lattice and
  # the Flow Graph, and writes and runs a test for every contradiction. Expected: the four bugs the lattice can
  # see (H1, H2, F1, F2) and B1, found through the stream the activity page opens in a real browser, on the
  # vulnerable twin; nothing on the fixed one.
  local want_vulnerable=5 want_fixed=0
  for t in vulnerable fixed; do
    cmd_reset >/dev/null
    local line got want
    line="$("$VF" discover "$SUITE/usage.toml" --scope "$DATA/scope.$t.toml" --trusted "$DATA/trusted" \
      --vault "$DATA/lab.vault.toml" --approve lab --ledger "$DATA/ledgers/discover-$t-$ts.jsonl" \
      --episodes "$DATA/episodes.jsonl" --kb "$DATA/kb.sqlite" --browser --out "$DATA/discover-$t-$ts" \
      2>"$DATA/discover-$t-$ts.err" | head -1)" || rc=1
    got="$(sed -n 's/.* \([0-9]*\) findings$/\1/p' <<<"$line")"
    want="want_$t"; want="${!want}"
    if [[ "$got" == "$want" ]]; then
      say "discovery: $t twin: $line: PASS"
    else
      say "discovery: $t twin: $line (expected $want findings): FAIL"
      tail -n 20 "$DATA/discover-$t-$ts.err" | sed 's/^/  stderr: /'
      rc=1
    fi
  done
  if compgen -G "$DATA/pcf/vulnerable-$ts/*.pcf" >/dev/null; then
    "$VF" report "$DATA/pcf/vulnerable-$ts" --trusted "$DATA/trusted" --title "Twin lab exit gate $ts" \
      --include "$DATA/coverage-vulnerable-$ts.md" --include "$DATA/exposure-$ts.md" \
      --out "$DATA/report-$ts.md" | sed 's/^/  /'
  fi
  if [[ $rc == 0 ]]; then say "exit gate: PASS"; else say "exit gate: FAIL"; fi
  return $rc
}

case "${1:-}" in
  up) shift; cmd_up "$@" ;;
  status) cmd_status ;;
  reset) cmd_reset ;;
  down) cmd_down ;;
  test) cmd_test ;;
  prepare) cmd_prepare ;;
  exit-gate) cmd_exit_gate ;;
  *) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
