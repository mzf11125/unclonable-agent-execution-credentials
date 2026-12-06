#!/usr/bin/env bash
# Regenerate the valid proof fixtures for the ERC-8380 nullifier circuit.
#
# Usage: script/gen_proofs.sh [prover-name]
#   prover-name selects noir/nullifier/<prover-name>.toml (default: Prover).
#
# Requires nargo 1.0.0-beta.21 and bb 5.0.0-nightly.20260324 on PATH.
# Writes test/fixtures/valid/proof and test/fixtures/valid/public_inputs.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CIRCUIT="$ROOT/noir/nullifier"
PROVER_NAME="${1:-Prover}"
FIXTURES="$ROOT/test/fixtures/valid"
BB_DIR="$CIRCUIT/target/bb"
TARGET="evm-no-zk"

if [[ ! -f "$CIRCUIT/$PROVER_NAME.toml" ]]; then
    echo "error: $CIRCUIT/$PROVER_NAME.toml not found" >&2
    exit 1
fi

cd "$CIRCUIT"
nargo compile
nargo execute --prover-name "$PROVER_NAME"

mkdir -p "$BB_DIR"
bb write_vk -b target/nullifier.json -o "$BB_DIR" -t "$TARGET"
bb prove -b target/nullifier.json -w "target/nullifier.gz" -k "$BB_DIR/vk" -o "$BB_DIR" -t "$TARGET"
bb verify -k "$BB_DIR/vk" -p "$BB_DIR/proof" -i "$BB_DIR/public_inputs" -t "$TARGET"

mkdir -p "$FIXTURES"
cp "$BB_DIR/proof" "$FIXTURES/proof"
cp "$BB_DIR/public_inputs" "$FIXTURES/public_inputs"
echo "wrote $FIXTURES/proof ($(stat -c %s "$FIXTURES/proof") bytes)"
echo "wrote $FIXTURES/public_inputs ($(stat -c %s "$FIXTURES/public_inputs") bytes)"
