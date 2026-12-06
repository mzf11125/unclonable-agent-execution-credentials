#!/usr/bin/env bash
# Rebuild the verifier from the circuit and fail if it differs from src/verifier/HonkVerifier.sol.
# Runs nargo compile, bb write_vk and bb write_solidity_verifier in a temp dir with the pinned
# flags (target evm-no-zk, same as script/gen_proofs.sh), then prints the vk hash.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
TARGET="evm-no-zk"
cp -r "$ROOT/noir/nullifier" "$TMP/circuit"
rm -rf "$TMP/circuit/target"
cd "$TMP/circuit"
nargo compile >/dev/null
mkdir -p "$TMP/bb"
bb write_vk -b target/nullifier.json -o "$TMP/bb" -t "$TARGET" >/dev/null
bb write_solidity_verifier -k "$TMP/bb/vk" -o "$TMP/HonkVerifier.sol" -t "$TARGET" >/dev/null
echo "vk hash: 0x$(xxd -p -c 64 "$TMP/bb/vk_hash")"
if diff -q "$TMP/HonkVerifier.sol" "$ROOT/src/verifier/HonkVerifier.sol" >/dev/null; then
    echo "verifier matches src/verifier/HonkVerifier.sol"
else
    echo "verifier DIFFERS from src/verifier/HonkVerifier.sol" >&2
    diff "$TMP/HonkVerifier.sol" "$ROOT/src/verifier/HonkVerifier.sol" | head -20 >&2
    exit 1
fi
