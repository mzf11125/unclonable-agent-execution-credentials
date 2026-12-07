#!/usr/bin/env bash
# Execute, prove and offchain verify N random full witnesses (default 20) for the nullifier circuit.
# The witnesses come from script/gen_diff_vectors.py with independent cast keccak values.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
N="${1:-20}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cp -r "$ROOT/noir/nullifier" "$TMP/circuit"
rm -rf "$TMP/circuit/target"
python3 "$ROOT/script/gen_diff_vectors.py" --witnesses "$TMP/w" "$N" >/dev/null
cd "$TMP/circuit"
B=target/bb
T=evm-no-zk
nargo compile >/dev/null
mkdir -p "$B"
bb write_vk -b target/nullifier.json -o "$B" -t "$T" >/dev/null
pass=0
for f in "$TMP"/w/*.toml; do
    name="$(basename "$f" .toml)"
    cp "$f" "$name.toml"
    nargo execute --prover-name "$name" >/dev/null
    bb prove -b target/nullifier.json -w target/nullifier.gz -k "$B/vk" -o "$B" -t "$T" >/dev/null
    bb verify -k "$B/vk" -p "$B/proof" -i "$B/public_inputs" -t "$T" >/dev/null
    pass=$((pass + 1))
done
echo "random witnesses verified offchain: $pass/$N"
