#!/usr/bin/env bash
# crAPI (github.com/OWASP/crAPI) as a third-party target: its own multi-service stack in Docker, images pinned
# by digest, two accounts of our own seeded through crAPI's own flows. crAPI has no fixed twin.
#
#   ./lab/thirdparty/crapi/crapi.sh up          start crAPI on :8888 (mail :8025), seed alice and bob, write the vault
#   ./lab/thirdparty/crapi/crapi.sh exit-gate   run the crAPI suite and compare with ground_truth.toml
#   ./lab/thirdparty/crapi/crapi.sh discover    vf discover from vf-tests/usage.toml (no hand-written tests)
#   ./lab/thirdparty/crapi/crapi.sh down        stop it (add --wipe to drop its databases)
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
DATA="$ROOT/lab/.data/crapi-harness"
SRC="$ROOT/lab/.data/crapi"            # crAPI's deploy/docker at the pinned tag (shared with lab.sh up --all)
TAG="v1.1.6"
VF="$ROOT/target/release/vf"
B="http://127.0.0.1:8888"
MAIL="http://127.0.0.1:8025"
mkdir -p "$DATA"

# crAPI publishes no per-release image tags for v1.1.6 except identity; :latest was pushed from the v1.1.6
# commit (700f03d, 2025-09-22). These are those images, by digest.
PIN=(
  "crapi-identity=crapi/crapi-identity@sha256:5d1db5b3ba8e02bc68711ec6fc4e35ed7cd8b87e63785ece9e7ff5b5e36c5260"
  "crapi-community=crapi/crapi-community@sha256:8ba0c7eda86ae065a673f1fa554d0109a24f25c5a8d65097ae024e5ee715c54e"
  "crapi-workshop=crapi/crapi-workshop@sha256:d4d2d94d35a31e211b04d5a771881f5ae13e358e8fa0804463ae3bace05dd815"
  "crapi-chatbot=crapi/crapi-chatbot@sha256:36d274d54182a8baddba7ede17282035bb43ab9cb9cf87927e1fe7109901e0aa"
  "crapi-web=crapi/crapi-web@sha256:b27d246c646bd33898e7d1d2095b6e7576c0993a7b81a73aa7386929493d7151"
  "mailhog=crapi/mailhog@sha256:015c23f79d40c9dc1800cd0a458503b89aeda3b585a12c37d53829d6c7d61fdd"
  "api.mypremiumdealership.com=crapi/gateway-service@sha256:97dade9daf0e758547b1686e2d3303c8c9b79838167f728a9211f0ee1f4622b0"
  "postgresdb=postgres@sha256:834a046089d76edd1d2e81c4741f3ad5d1853646ededc86c2708936aad31c1ed"
  "mongodb=mongo@sha256:4be76f674fc4b27859816811b8baa3c51830eb1dbf4ca81a51e26b79edd662ef"
  "chromadb=chromadb/chroma@sha256:1e0b73a187a28757c572acba508c46f48c9e8b0acaf5c20e6d95cdedce1acdf6"
)

say() { printf '\033[1m%s\033[0m\n' "$*"; }
py() { (cd "$DATA" && python3 -I -c "$1"); }   # reads crAPI's answers as data, from an isolated directory

compose() {
  (cd "$SRC/deploy/docker" && LISTEN_IP=127.0.0.1 docker compose -p vf-crapi -f docker-compose.yml -f "$DATA/pinned.yml" "$@")
}

fetch() {
  if [[ ! -f "$SRC/deploy/docker/docker-compose.yml" ]]; then
    say "fetching crAPI's compose file at $TAG"
    rm -rf "$SRC"
    git clone -q --depth 1 --branch "$TAG" --filter=blob:none --sparse https://github.com/OWASP/crAPI.git "$SRC"
    git -C "$SRC" sparse-checkout set deploy/docker
  fi
  { echo "services:"; for p in "${PIN[@]}"; do printf '  %s:\n    image: %s\n' "${p%%=*}" "${p#*=}"; done; } >"$DATA/pinned.yml"
}

wait_up() { # the gateway answers and every service behind it does (an unauthenticated call gets 401)
  local code
  for _ in $(seq 1 120); do
    code="$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' "$B/workshop/api/shop/products" || true)"
    if [[ $code == 401 ]] &&
      [[ "$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' "$B/community/api/v2/community/posts/recent" || true)" == 401 ]] &&
      [[ "$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' "$B/identity/api/v2/vehicle/vehicles" || true)" == 401 ]]; then
      return 0
    fi
    sleep 2
  done
  echo "crAPI didn't come up on $B" >&2
  exit 2
}

password() { # name: a password of our own for this data directory, made once
  local f="$DATA/$1.password"
  [[ -s $f ]] || { printf 'Vf-%s-a1!' "$(head -c 9 /dev/urandom | od -An -tx1 | tr -d ' \n')" >"$f"; chmod 600 "$f"; }
  cat "$f"
}

api() { # method path token [json]
  local args=(-s --noproxy '*' -X "$1" -H 'content-type: application/json')
  [[ -n $3 ]] && args+=(-H "authorization: Bearer $3")
  [[ -n ${4:-} ]] && args+=(-d "$4")
  curl "${args[@]}" "$B$2"
}

login() { # email password -> token
  api POST /identity/api/auth/login "" "{\"email\":\"$1\",\"password\":\"$2\"}" |
    py '
import json, sys
try:
    print(json.load(sys.stdin).get("token") or "")
except ValueError:
    print("")'
}

vin_pin() { # email -> "VIN PIN" from crAPI's newest vehicle mail in its mail catcher
  curl -s --noproxy '*' "$MAIL/api/v2/search?kind=to&query=$1" | py '
import json, sys, re, quopri
for m in json.load(sys.stdin).get("items", []):
    t = quopri.decodestring(m["Raw"]["Data"].encode()).decode("utf-8", "replace")
    v = re.search(r"VIN: </font><font[^>]*>([A-Z0-9]{17})<", t)
    p = re.search(r"Pincode: <font[^>]*>([0-9]{4})<", t)
    if v and p:
        print(v.group(1), p.group(1))
        break'
}

# One of our accounts, set up the way a person would: sign up, add the vehicle crAPI mails, write a post,
# contact a mechanic, buy something. Idempotent: each step runs only if its result isn't there yet.
seed() { # name phone
  local name=$1 phone=$2 email="vf-$1@crapi.test" pw t vehicles vin
  pw="$(password "$name")"
  t="$(login "$email" "$pw")"
  if [[ -z $t ]]; then
    api POST /identity/api/auth/signup "" \
      "{\"name\":\"vf $name\",\"email\":\"$email\",\"number\":\"$phone\",\"password\":\"$pw\"}" >/dev/null
    t="$(login "$email" "$pw")"
    [[ -n $t ]] || { echo "couldn't sign up or log in $email" >&2; exit 2; }
  fi
  vehicles="$(api GET /identity/api/v2/vehicle/vehicles "$t")"
  if [[ "$(py 'import json,sys; print(len(json.load(sys.stdin)))' <<<"$vehicles")" == 0 ]]; then
    local vp=""
    for _ in $(seq 1 20); do vp="$(vin_pin "$email")"; [[ -n $vp ]] && break; sleep 1; done
    [[ -n $vp ]] || { api POST /identity/api/v2/vehicle/resend_email "$t" >/dev/null; sleep 3; vp="$(vin_pin "$email")"; }
    set -- $vp
    api POST /identity/api/v2/vehicle/add_vehicle "$t" "{\"vin\":\"$1\",\"pincode\":\"$2\"}" >/dev/null
    vehicles="$(api GET /identity/api/v2/vehicle/vehicles "$t")"
  fi
  vin="$(py 'import json,sys; print(json.load(sys.stdin)[0]["vin"])' <<<"$vehicles")"
  if ! api GET "/community/api/v2/community/posts/recent?limit=100" "$t" | grep -q "\"email\":\"$email\""; then
    api POST /community/api/v2/community/posts "$t" \
      "{\"title\":\"$name's car\",\"content\":\"Anyone else hear a rattle at 50 mph?\"}" >/dev/null
  fi
  if [[ "$(api GET "/workshop/api/merchant/service_requests/$vin" "$t" | py 'import json,sys; print(json.load(sys.stdin).get("count",0))')" == 0 ]]; then
    # An unguessable problem description: only this account ever wrote it.
    local marker; marker="vfseed$(head -c 10 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    api POST /workshop/api/merchant/contact_mechanic "$t" \
      "{\"mechanic_code\":\"TRAC_JHN\",\"problem_details\":\"$marker\",\"vin\":\"$vin\",\"mechanic_api\":\"http://crapi-web/workshop/api/mechanic/receive_report\",\"repeat_request_if_failed\":false,\"number_of_repeats\":1}" >/dev/null
  fi
  if [[ "$(api GET /workshop/api/shop/orders/all "$t" | py 'import json,sys; print(json.load(sys.stdin).get("count",0))')" == 0 ]]; then
    api POST /workshop/api/shop/orders "$t" '{"product_id":1,"quantity":1}' >/dev/null
  fi
  # A profile video (C7 deletes it: every exit gate seeds again). crAPI stores the bytes as they come.
  if [[ "$(api GET /identity/api/v2/user/dashboard "$t" | py 'import json,sys; print(json.load(sys.stdin).get("video_id") or 0)')" == 0 ]]; then
    local video; video="$DATA/vfseed$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n').mp4"
    head -c 4096 /dev/urandom >"$video"
    curl -s --noproxy '*' -H "authorization: Bearer $t" -F "file=@$video;type=video/mp4" \
      "$B/identity/api/v2/user/videos" >/dev/null
    rm -f "$video"
  fi
  echo "  seeded $name ($email): vehicle $vin, a post, a mechanic report, an order, a video"
}

seed_all() {
  seed alice 5550000001
  seed bob 5550000002
}

cmd_up() {
  fetch
  say "starting crAPI $TAG (pinned images)"
  compose up -d --quiet-pull 2>&1 | tail -n 3
  wait_up
  echo "  up: crAPI on $B, mail on $MAIL"
  seed_all
  {
    echo 'format = "vf.vault/1"'
    for n in alice bob; do
      printf '[credential."vf://crapi/%s"]\nusername = "vf-%s@crapi.test"\npassword = "%s"\n' "$n" "$n" "$(password "$n")"
    done
  } >"$DATA/vault.toml"
  chmod 600 "$DATA/vault.toml"
  echo "  vault: $DATA/vault.toml"
}

cmd_down() {
  fetch
  if [[ ${1:-} == --wipe ]]; then compose down -v; else compose down; fi
  say "crAPI stopped"
}

signed_scope() {
  "$ROOT/lab/lab.sh" prepare >/dev/null   # builds vf and the lab signing key
  cp "$HERE/scope.toml" "$DATA/scope.toml"
  rm -f "$DATA/scope.toml.sig"
  "$VF" scope sign "$DATA/scope.toml" --key "$ROOT/lab/.data/signing.key" >/dev/null
}

cmd_exit_gate() {
  signed_scope
  wait_up
  local ts rc=0; ts="$(date -u +%Y%m%dT%H%M%SZ)"
  mkdir -p "$DATA/ledgers" "$DATA/pcf"
  seed_all >/dev/null   # puts back what the last run's C7 deleted
  say "crAPI exit gate"
  "$VF" suite "$HERE/vf-tests" --scope "$DATA/scope.toml" --trusted "$ROOT/lab/.data/trusted" --vault "$DATA/vault.toml" \
    --approve lab --ground-truth "$HERE/ground_truth.toml" --twin vulnerable \
    --ledger "$DATA/ledgers/suite-$ts.jsonl" --episodes "$DATA/episodes.jsonl" \
    --pcf-dir "$DATA/pcf/$ts" --sign-key "$ROOT/lab/.data/signing.key" || rc=1
  if [[ $rc == 0 ]]; then say "crAPI exit gate: PASS"; else say "crAPI exit gate: FAIL"; fi
  return $rc
}

cmd_discover() {
  signed_scope
  wait_up
  local ts; ts="$(date -u +%Y%m%dT%H%M%SZ)"
  mkdir -p "$DATA/ledgers"
  # Each user's own vehicle, read from the app as that user, fills the usage file's @...@ values.
  local usage="$DATA/usage.toml" n t v
  cp "$HERE/vf-tests/usage.toml" "$usage"
  for n in alice bob; do
    t="$(login "vf-$n@crapi.test" "$(password "$n")")"
    v="$(api GET /identity/api/v2/vehicle/vehicles "$t")"
    sed -i -e "s/@${n^^}_VEHICLE@/$(py 'import json,sys; print(json.load(sys.stdin)[0]["uuid"])' <<<"$v")/g" \
      -e "s/@${n^^}_VIN@/$(py 'import json,sys; print(json.load(sys.stdin)[0]["vin"])' <<<"$v")/g" \
      -e "s/@${n^^}_ORDER@/$(api GET /workshop/api/shop/orders/all "$t" | py 'import json,sys; print(json.load(sys.stdin)["orders"][0]["id"])')/g" \
      "$usage"
  done
  say "crAPI discovery (no hand-written tests)"
  # The whole output, then its first line: `| head -1` closes the pipe while vf is still printing.
  local out line
  out="$("$VF" discover "$usage" --scope "$DATA/scope.toml" --trusted "$ROOT/lab/.data/trusted" \
    --vault "$DATA/vault.toml" --approve lab --ledger "$DATA/ledgers/discover-$ts.jsonl" \
    --episodes "$DATA/episodes.jsonl" --out "$DATA/discover-$ts")"
  line="${out%%$'\n'*}"
  echo "  $line"
  echo "  summary: $DATA/discover-$ts/summary.md"
  # Expected (README): C1, C4 and C14 as findings from id-level contradictions (the owner's own record through
  # a door another door hides it behind); a user reading an order held at G5 (anonymous is the real attacker);
  # the two unauthenticated service-request contradictions held at G10 (crAPI can't delete the report the
  # generated test files).
  if [[ $line == *" 6 contradictions, "*" 3 findings" ]]; then say "crAPI discovery: PASS"; else
    say "crAPI discovery: FAIL (expected 6 contradictions, 3 findings)"
    return 1
  fi
}

case "${1:-}" in
  up) cmd_up ;;
  down) shift; cmd_down "$@" ;;
  exit-gate) cmd_exit_gate ;;
  discover) cmd_discover ;;
  *) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
