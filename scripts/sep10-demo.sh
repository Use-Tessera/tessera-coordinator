#!/usr/bin/env bash
# A Tessera group logs in to a real SEP-10 server on testnet:
#   2-of-3 keygen -> three signers whose policy lists the server under [[sep10]]
#   -> fetch the server's challenge -> the coordinator collects a threshold
#   signature (never submitted) -> the server returns a session token for the
#   group account. The same challenge is refused by a policy without [[sep10]].
#
# Needs `tessera` and `tessera-signer` (Use-Tessera/tessera v0.3.0 or later),
# `tessera-coordinator`, curl and python3. Uses ports 7400-7403.
set -euo pipefail

TESSERA_POLICY=${TESSERA_POLICY:?set TESSERA_POLICY to a testnet policy file, e.g. tessera/examples/policy.toml}
HOME_DOMAIN=${HOME_DOMAIN:-testanchor.stellar.org}
WORK=$(mktemp -d)
abspath() { local p; p="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"; command -v cygpath >/dev/null && cygpath -m "$p" || echo "$p"; }
PIDS=()
trap 'kill "${PIDS[@]}" 2>/dev/null || true; rm -rf "$WORK"' EXIT
json() { python3 -c "import json,sys; print(json.load(sys.stdin)$1)"; }

echo "==> reading https://$HOME_DOMAIN/.well-known/stellar.toml"
TOML=$(curl -fsS "https://$HOME_DOMAIN/.well-known/stellar.toml")
SIGNING_KEY=$(sed -n 's/^SIGNING_KEY *= *"\(G[A-Z2-7]*\)".*/\1/p' <<<"$TOML")
AUTH=$(sed -n 's/^WEB_AUTH_ENDPOINT *= *"\([^"]*\)".*/\1/p' <<<"$TOML")
echo "    signing key $SIGNING_KEY"
echo "    endpoint    $AUTH"

export TESSERA_PASSPHRASE="demo-$(date +%s)-$RANDOM"
export TESSERA_TOKEN="token-$RANDOM$RANDOM"
export TESSERA_API_TOKEN="api-$RANDOM$RANDOM"

echo "==> generating a 2-of-3 group"
ACCOUNT=$(tessera keygen --threshold 2 --signers 3 --out "$WORK")
echo "    account $ACCOUNT"
curl -fsS "https://friendbot.stellar.org/?addr=$ACCOUNT" >/dev/null

# The signers' policy: the base policy plus this one server.
cp "$TESSERA_POLICY" "$WORK/base.toml"
{ cat "$TESSERA_POLICY"; printf '\n[[sep10]]\nhome_domain = "%s"\nsigning_key = "%s"\n' "$HOME_DOMAIN" "$SIGNING_KEY"; } >"$WORK/policy.toml"

for i in 1 2 3; do
  mkdir -p "$WORK/state-$i"
  cat >"$WORK/signer-$i.toml" <<EOF
listen = "127.0.0.1:740$i"
network = "testnet"
share = "share-$i.json"
policy = "$(abspath "$WORK/policy.toml")"
state_dir = "state-$i"
token_env = "TESSERA_TOKEN"
EOF
  tessera-signer --config "$WORK/signer-$i.toml" >"$WORK/signer-$i.log" 2>&1 &
  PIDS+=($!)
done
cat >"$WORK/coordinator.toml" <<EOF
listen = "127.0.0.1:7400"
network = "testnet"
audit_log = "audit.jsonl"
api_token_env = "TESSERA_API_TOKEN"
$(for i in 1 2 3; do printf '[[signer]]\nurl = "http://127.0.0.1:740%s"\ntoken_env = "TESSERA_TOKEN"\n' "$i"; done)
EOF
sleep 2
tessera-coordinator serve --config "$WORK/coordinator.toml" 2>"$WORK/coordinator.log" &
PIDS+=($!)
for _ in $(seq 20); do curl -fsS -H "Authorization: Bearer $TESSERA_API_TOKEN" http://127.0.0.1:7400/v1/group >/dev/null 2>&1 && break; sleep 1; done

echo "==> asking $HOME_DOMAIN for a challenge"
CHALLENGE=$(curl -fsS "$AUTH?account=$ACCOUNT" | json '["transaction"]')
tessera inspect --network testnet "$CHALLENGE" | sed 's/^/    /'

echo "==> a signer without [[sep10]] refuses it"
if tessera check --policy "$WORK/base.toml" --account "$ACCOUNT" "$CHALLENGE" | sed 's/^/    /'; then
  echo "unexpected: the challenge was approved without [[sep10]]" >&2
  exit 1
fi

echo "==> the group signs it (2 of 3 signers; nothing is submitted)"
SIGNED=$(curl -fsS -X POST http://127.0.0.1:7400/v1/sign \
  -H "Authorization: Bearer $TESSERA_API_TOKEN" -H 'Content-Type: application/json' \
  -d "{\"envelope\": \"$CHALLENGE\", \"submit\": false}")
echo "    signers $(json '["signers"]' <<<"$SIGNED")"

echo "==> sending it back to $HOME_DOMAIN"
TOKEN=$(curl -fsS -X POST "$AUTH" -H 'Content-Type: application/json' \
  -d "{\"transaction\": \"$(json '["envelope"]' <<<"$SIGNED")\"}" | json '["token"]')
python3 - "$TOKEN" "$ACCOUNT" <<'PY'
import base64, json, sys
token, account = sys.argv[1], sys.argv[2]
payload = token.split(".")[1]
claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
print(f"    session token for {claims['sub']}, issued by {claims['iss']}")
assert claims["sub"] == account, "token is for another account"
PY
echo "==> logged in"
