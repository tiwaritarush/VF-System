#!/usr/bin/env bash
# OWASP Juice Shop as a third-party target: the image lab/compose.yaml builds from the pinned v20.3.0 commit,
# two customer accounts of our own, Juice Shop's seeded administrator. Juice Shop has no fixed twin.
#
#   ./lab/thirdparty/juiceshop/juiceshop.sh up          a fresh Juice Shop on :3000, seeded, scope and vault written
#   ./lab/thirdparty/juiceshop/juiceshop.sh exit-gate   a fresh Juice Shop, then the suite against ground_truth.toml
#   ./lab/thirdparty/juiceshop/juiceshop.sh discover    vf discover from vf-tests/usage.toml (no hand-written tests)
#   ./lab/thirdparty/juiceshop/juiceshop.sh down
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
DATA="$ROOT/lab/.data/juiceshop-harness"
VF="$ROOT/target/release/vf"
B="http://127.0.0.1:3000"
mkdir -p "$DATA"
# The suite renders Juice Shop's single-page UI in vf's browser: Playwright's headless shell, if VF_CHROME
# isn't set (npx -y playwright@1.63.0 install chromium-headless-shell).
if [[ -z ${VF_CHROME:-} ]]; then
  VF_CHROME="$(ls -d "$HOME"/.cache/ms-playwright/chromium_headless_shell-*/chrome-headless-shell-linux64/chrome-headless-shell 2>/dev/null | tail -1 || true)"
  export VF_CHROME
fi

say() { printf '\033[1m%s\033[0m\n' "$*"; }
py() { (cd "$DATA" && python3 -I -c "$1"); }   # reads Juice Shop's answers as data, from an isolated directory
compose() { docker compose -f "$ROOT/lab/compose.yaml" --profile third-party "$@"; }

password() { # name: a password of our own for this data directory, made once
  local f="$DATA/$1.password"
  [[ -s $f ]] || { printf 'Vf-%s-a1!' "$(head -c 9 /dev/urandom | od -An -tx1 | tr -d ' \n')" >"$f"; chmod 600 "$f"; }
  cat "$f"
}
marker() { printf 'vfseed%s' "$(head -c 10 /dev/urandom | od -An -tx1 | tr -d ' \n')"; }

api() { # method path token [json]
  local args=(-s --noproxy '*' -X "$1" -H 'content-type: application/json')
  [[ -n $3 ]] && args+=(-H "authorization: Bearer $3")
  [[ -n ${4:-} ]] && args+=(-d "$4")
  curl "${args[@]}" "$B$2"
}

login() { # email password -> the login answer (token, basket id)
  api POST /rest/user/login "" "{\"email\":\"$1\",\"password\":\"$2\"}"
}
field() { # python expression over the JSON on stdin, d = the document; prints "" if it isn't there
  py "
import json, sys
try:
    d = json.load(sys.stdin)
    print($1)
except Exception:
    print('')"
}

fresh() { # a new container: Juice Shop recreates its database on start
  if ! docker image inspect vf/juice-shop:v20.3.0 >/dev/null 2>&1; then
    say "building Juice Shop v20.3.0 from its pinned commit"
    compose build juice-shop
  fi
  compose up -d --force-recreate juice-shop 2>&1 | tail -n 1
  for _ in $(seq 1 90); do
    curl -fs --noproxy '*' -o /dev/null "$B/rest/admin/application-version" && return 0
    sleep 2
  done
  echo "Juice Shop didn't come up on $B" >&2
  exit 2
}

# One customer, set up the way a person would: register, put something in the basket, save an address, review
# a product nobody else has reviewed. Fills that customer's ids into the scope.
seed() { # name product-to-review
  local name=$1 product=$2 email="vf-$1@juice.test" pw ans t bid uid
  pw="$(password "$name")"
  ans="$(login "$email" "$pw")"
  if [[ -z "$(field 'd["authentication"]["token"]' <<<"$ans")" ]]; then
    api POST /api/Users "" \
      "{\"email\":\"$email\",\"password\":\"$pw\",\"passwordRepeat\":\"$pw\",\"securityQuestion\":{\"id\":1},\"securityAnswer\":\"vf\"}" >/dev/null
    ans="$(login "$email" "$pw")"
  fi
  t="$(field 'd["authentication"]["token"]' <<<"$ans")"
  bid="$(field 'd["authentication"]["bid"]' <<<"$ans")"
  [[ -n $t && -n $bid ]] || { echo "couldn't register or log in $email" >&2; exit 2; }
  uid="$(api GET "/rest/basket/$bid" "$t" | field 'd["data"]["UserId"]')"
  if [[ "$(api GET "/rest/basket/$bid" "$t" | field 'len(d["data"]["Products"])')" == 0 ]]; then
    api POST /api/BasketItems "$t" "{\"ProductId\":1,\"BasketId\":\"$bid\",\"quantity\":1}" >/dev/null
  fi
  if [[ "$(api GET /api/Addresss "$t" | field 'len(d["data"])')" == 0 ]]; then
    api POST /api/Addresss "$t" "{\"fullName\":\"vf $name\",\"mobileNum\":5550000001,\"zipCode\":\"10001\",\"streetAddress\":\"$(marker)\",\"city\":\"Springfield\",\"state\":\"NY\",\"country\":\"US\"}" >/dev/null
  fi
  if [[ "$(api GET /api/Cards "$t" | field 'len(d["data"])')" == 0 ]]; then
    api POST /api/Cards "$t" "{\"fullName\":\"vf $name\",\"cardNum\":\"4111111111111111\",\"expMonth\":1,\"expYear\":2099}" >/dev/null
  fi
  if ! api GET "/rest/products/$product/reviews" "" | grep -q "\"author\":\"$email\""; then
    api PUT "/rest/products/$product/reviews" "$t" "{\"message\":\"$(marker)\",\"author\":\"$email\"}" >/dev/null
  fi
  sed -i -e "s/@${name^^}_USER_ID@/$uid/" -e "s/@${name^^}_BASKET_ID@/$bid/" "$DATA/scope.toml"
  echo "  seeded $name ($email): user $uid, basket $bid with an item, a card, an address, a review of product $product"
}

seed_all() {
  cp "$HERE/scope.toml" "$DATA/scope.toml"
  seed alice 4
  seed bob 5
  [[ -n "$(login admin@juice-sh.op admin123 | field 'd["authentication"]["token"]')" ]] ||
    { echo "Juice Shop's seeded administrator can't log in" >&2; exit 2; }
  {
    echo 'format = "vf.vault/1"'
    for n in alice bob; do
      printf '[credential."vf://juiceshop/%s"]\nusername = "vf-%s@juice.test"\npassword = "%s"\n' "$n" "$n" "$(password "$n")"
    done
    # Juice Shop's own published lab administrator.
    printf '[credential."vf://juiceshop/admin"]\nusername = "admin@juice-sh.op"\npassword = "admin123"\n'
  } >"$DATA/vault.toml"
  chmod 600 "$DATA/vault.toml"
  "$ROOT/lab/lab.sh" prepare >/dev/null   # builds vf and the lab signing key
  rm -f "$DATA/scope.toml.sig"
  "$VF" scope sign "$DATA/scope.toml" --key "$ROOT/lab/.data/signing.key" >/dev/null
  echo "  scope: $DATA/scope.toml (signed); vault: $DATA/vault.toml"
}

cmd_up() {
  say "starting a fresh Juice Shop v20.3.0"
  fresh
  echo "  up: Juice Shop on $B"
  seed_all
}

cmd_down() {
  compose rm -sf juice-shop >/dev/null
  say "Juice Shop stopped"
}

cmd_exit_gate() {
  cmd_up   # a fresh database: J4 leaves users behind that Juice Shop can't delete
  local ts rc=0; ts="$(date -u +%Y%m%dT%H%M%SZ)"
  mkdir -p "$DATA/ledgers" "$DATA/pcf"
  say "Juice Shop exit gate"
  "$VF" suite "$HERE/vf-tests" --scope "$DATA/scope.toml" --trusted "$ROOT/lab/.data/trusted" --vault "$DATA/vault.toml" \
    --approve lab --ground-truth "$HERE/ground_truth.toml" --twin vulnerable \
    --ledger "$DATA/ledgers/suite-$ts.jsonl" --episodes "$DATA/episodes.jsonl" \
    --pcf-dir "$DATA/pcf/$ts" --sign-key "$ROOT/lab/.data/signing.key" || rc=1
  if [[ $rc == 0 ]]; then say "Juice Shop exit gate: PASS"; else say "Juice Shop exit gate: FAIL"; fi
  return $rc
}

cmd_discover() {
  [[ -s "$DATA/scope.toml.sig" ]] || { echo "run up first" >&2; exit 2; }
  local ts usage="$DATA/usage.toml"; ts="$(date -u +%Y%m%dT%H%M%SZ)"
  mkdir -p "$DATA/ledgers"
  # Each customer's own basket id (from the signed scope) fills the usage file's @...@ values.
  cp "$HERE/vf-tests/usage.toml" "$usage"
  for n in alice bob; do
    local bid; bid="$(grep -A6 "^name = \"$n\"" "$DATA/scope.toml" | sed -n 's/.*basket_id = "\([0-9]*\)".*/\1/p')"
    sed -i "s/@${n^^}_BASKET_ID@/$bid/g" "$usage"
  done
  say "Juice Shop discovery (no hand-written tests)"
  # The whole output, then its first line: `| head -1` closes the pipe while vf is still printing.
  local out line
  out="$("$VF" discover "$usage" --scope "$DATA/scope.toml" --trusted "$ROOT/lab/.data/trusted" \
    --vault "$DATA/vault.toml" --approve lab --ledger "$DATA/ledgers/discover-$ts.jsonl" \
    --episodes "$DATA/episodes.jsonl" --out "$DATA/discover-$ts")"
  line="${out%%$'\n'*}"
  echo "  $line"
  echo "  summary: $DATA/discover-$ts/summary.md"
  # Expected (README): no contradiction. Addresses and cards are protected; baskets (View Basket), basket items
  # and complaints are readable by other customers, but no door of Juice Shop's own refuses them: 10 leads.
  if [[ $line == *" 0 contradictions, 10 leads, "*" 0 findings" ]]; then say "Juice Shop discovery: PASS"; else
    say "Juice Shop discovery: FAIL (expected 0 contradictions, 10 leads, 0 findings)"
    return 1
  fi
}

case "${1:-}" in
  up) cmd_up ;;
  down) cmd_down ;;
  exit-gate) cmd_exit_gate ;;
  discover) cmd_discover ;;
  *) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
