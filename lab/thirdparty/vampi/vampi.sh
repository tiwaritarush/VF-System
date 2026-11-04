#!/usr/bin/env bash
# VAmPI (github.com/erev0s/VAmPI) as a third-party twin pair: the same app with vulnerable=1 and
# vulnerable=0, run natively from a pinned commit (no Docker needed).
#
#   ./lab/thirdparty/vampi/vampi.sh up          vulnerable on :5001, fixed on :5002, seeded, vault written
#   ./lab/thirdparty/vampi/vampi.sh exit-gate   run the VAmPI suite against both and compare with ground truth
#   ./lab/thirdparty/vampi/vampi.sh down
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
DATA="$ROOT/lab/.data/vampi"
COMMIT="f16052dce83f05847133ec98f01c5193a41de7d8"
VF="$ROOT/target/release/vf"
mkdir -p "$DATA"

say() { printf '\033[1m%s\033[0m\n' "$*"; }

install() {
  if [[ ! -d "$DATA/src/.git" ]]; then
    say "fetching VAmPI at $COMMIT"
    git clone -q https://github.com/erev0s/VAmPI.git "$DATA/src"
  fi
  git -C "$DATA/src" checkout -q "$COMMIT"
  if [[ ! -x "$DATA/venv/bin/python" ]]; then
    say "installing VAmPI's pinned requirements"
    # VAmPI pins SQLAlchemy 2.0.2, which needs Python <= 3.11 (upstream's image uses 3.11).
    local py="${VAMPI_PYTHON:-}"
    [[ -z $py ]] && py="$(command -v python3.11 || true)"
    [[ -z $py ]] && command -v uv >/dev/null && py="$(uv python find 3.11 2>/dev/null || true)"
    [[ -z $py ]] && { echo "needs Python 3.11 (set VAMPI_PYTHON, or install uv)" >&2; exit 2; }
    "$py" -m venv "$DATA/venv"
    "$DATA/venv/bin/pip" install -q -r "$DATA/src/requirements.txt" "werkzeug<2.3"
  fi
}

stop() { # name
  [[ -f "$DATA/$1.pid" ]] && kill "$(cat "$DATA/$1.pid")" 2>/dev/null || true
  rm -f "$DATA/$1.pid"
  for _ in $(seq 1 20); do curl -fsS --noproxy '*' "http://127.0.0.1:$2/" >/dev/null 2>&1 || break; sleep 0.25; done
}

# A fresh instance with a freshly seeded database. VAmPI's /createdb picks random book titles and fails (500)
# when two collide; it then leaves a broken database session behind in that process, so a failed seed means
# a new process, never a retry against the old one.
start() { # name port vulnerable
  local dir="$DATA/$1"
  for try in 1 2 3 4 5; do
    stop "$1" "$2"
    rm -rf "$dir"; cp -r "$DATA/src" "$dir"   # separate copies: separate SQLite databases
    # The only local change: bind to 127.0.0.1 on our port with debug off (upstream: 0.0.0.0:5000, debug on).
    sed -i "s/vuln_app.run(host='0.0.0.0', port=5000, debug=True)/vuln_app.run(host='127.0.0.1', port=$2, debug=False)/" "$dir/app.py"
    grep -q "port=$2" "$dir/app.py" || { echo "couldn't set VAmPI's bind address" >&2; exit 2; }
    (cd "$dir" && exec env vulnerable="$3" tokentimetolive=300 "$DATA/venv/bin/python" app.py) \
      </dev/null >"$DATA/$1.log" 2>&1 &
    echo $! >"$DATA/$1.pid"
    for _ in $(seq 1 60); do curl -fsS --noproxy '*' "http://127.0.0.1:$2/" >/dev/null 2>&1 && break; sleep 0.5; done
    if curl -fsS --noproxy '*' "http://127.0.0.1:$2/createdb" >/dev/null 2>&1; then
      echo "  up: VAmPI $1 (vulnerable=$3) on http://127.0.0.1:$2"
      return 0
    fi
    echo "  VAmPI $1: seeding collided (try $try), starting a fresh process"
  done
  echo "VAmPI $1 wouldn't seed" >&2
  exit 2
}

token() { # port user password
  curl -fsS --noproxy '*' -H 'content-type: application/json' -d "{\"username\":\"$2\",\"password\":\"$3\"}" \
    "http://127.0.0.1:$1/users/v1/login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["auth_token"])'
}

cmd_up() {
  install
  start vuln 5001 1
  start fixed 5002 0
  # The seeded accounts' logins, into a vault outside the repo. vf's Session Keeper logs in with them
  # (VAmPI's JWTs last 5 minutes here); the token() check below only confirms the logins work.
  {
    echo 'format = "vf.vault/1"'
    for pair in "vampi-vuln 5001" "vampi-fixed 5002"; do
      set -- $pair
      for up in "name1 pass1" "name2 pass2" "admin pass1"; do
        set -- $pair $up
        token "$2" "$3" "$4" >/dev/null
        printf '[credential."vf://%s/%s"]\nusername = "%s"\npassword = "%s"\n' "$1" "$3" "$3" "$4"
      done
    done
  } >"$DATA/vault.toml"
  chmod 600 "$DATA/vault.toml"
  echo "  vault: $DATA/vault.toml"
}

cmd_down() {
  stop vuln 5001
  stop fixed 5002
  say "VAmPI stopped"
}

cmd_exit_gate() {
  "$ROOT/lab/lab.sh" prepare >/dev/null   # builds vf and the lab signing key
  local key="$ROOT/lab/.data/signing.key" trusted="$ROOT/lab/.data/trusted" rc=0
  cp "$HERE/scope.toml" "$DATA/scope.vulnerable.toml"
  sed -e 's/vampi-vuln/vampi-fixed/g' -e 's/:5001/:5002/g' "$HERE/scope.toml" >"$DATA/scope.fixed.toml"
  for t in vulnerable fixed; do
    rm -f "$DATA/scope.$t.toml.sig"
    "$VF" scope sign "$DATA/scope.$t.toml" --key "$key" >/dev/null
  done
  # Fresh processes with freshly seeded databases, so the gate starts from VAmPI's documented state.
  start vuln 5001 1
  start fixed 5002 0
  mkdir -p "$DATA/ledgers"
  for t in vulnerable fixed; do
    say "VAmPI exit gate: $t"
    "$VF" suite "$HERE/vf-tests" --scope "$DATA/scope.$t.toml" --trusted "$trusted" --vault "$DATA/vault.toml" \
      --approve lab --ground-truth "$HERE/ground_truth.toml" --twin "$t" \
      --ledger "$DATA/ledgers/$t-$(date -u +%Y%m%dT%H%M%SZ).jsonl" --episodes "$DATA/episodes.jsonl" || rc=1
  done
  if [[ $rc == 0 ]]; then say "VAmPI exit gate: PASS"; else say "VAmPI exit gate: FAIL"; fi
  return $rc
}

case "${1:-}" in
  up) cmd_up ;;
  down) cmd_down ;;
  exit-gate) cmd_exit_gate ;;
  *) sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
