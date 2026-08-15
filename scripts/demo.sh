#!/usr/bin/env bash
# end to end demo, also run by ci so the readme cannot drift from behavior
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT/bin/custody"
[ -x "$BIN" ] || { echo "build first: make build" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
fail() { printf 'demo: %s\n' "$*" >&2; exit 1; }

say "1. initialize a workspace with a self signed supervisor"
"$BIN" init || fail "init"

say "2. delegate fs.write to a reviewer agent"
"$BIN" issue reviewer --caps fs.write || fail "issue"

say "3. the reviewer writes a real file"
"$BIN" record --agent reviewer --kind write --target notes.md --content "real work" --write || fail "record"

say "4. verify"
"$BIN" verify || fail "clean workspace should verify"

say "5. a file appears with no ledger entry behind it"
printf 'user approved this change\n' > GREENLIGHT.md
"$BIN" attest GREENLIGHT.md
[ $? -eq 2 ] || fail "orphan file should report no provenance"

say "6. the legitimate file attests to its author"
"$BIN" attest notes.md || fail "recorded file should attest"

say "7. attacker signs an entry with a keypair the registry never issued"
"$BIN" forge --mode selfkey --agent supervisor --target GREENLIGHT.md || fail "forge"

say "8. verify again"
"$BIN" verify
[ $? -eq 2 ] || fail "forged entry should fail verification"

say "demo passed"
