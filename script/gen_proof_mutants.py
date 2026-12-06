#!/usr/bin/env python3
"""Differential fuzzing corpus for the ERC-8380 nullifier verifier.

The committed proof fixtures are mutated in deterministic ways. Each mutated proof is
then checked with bb verify using the pinned toolchain and target. The resulting
verdict is the ground truth that test/e2e/VerifierDifferential.t.sol compares against
the generated Solidity verifier behind its adapter.

Every expected value comes from bb verify, never from this script's own reasoning. The
script only builds byte strings and records what bb decided.

Usage:
  script/gen_proof_mutants.py --vk noir/nullifier/target/bb/vk

Requires nargo 1.0.0 and bb 6.0.0 on PATH, plus the committed proof fixtures.
"""
import argparse
import json
import random
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "test/fixtures"
OUT = FIXTURES / "mutants"
SCENARIOS = [
    "valid",
    "coupled_idx0",
    "coupled_idx1",
    "unit_idx1",
    "action42_idx0",
    "grief_idx0",
]
TARGET = "evm-no-zk"
SEED = 1953


def tool_version(cmd, args):
    try:
        out = subprocess.run([cmd] + args, capture_output=True, text=True, check=True)
        return out.stdout.strip().splitlines()[0]
    except Exception:
        return "unknown"


def bb_verdict(vk, proof_path, pi_path):
    proc = subprocess.run(
        ["bb", "verify", "-k", str(vk), "-p", str(proof_path), "-i", str(pi_path), "-t", TARGET],
        capture_output=True,
        text=True,
    )
    return proc.returncode, (proc.stdout + proc.stderr).strip()


def base_data():
    data = {}
    for name in SCENARIOS:
        proof = (FIXTURES / name / "proof").read_bytes()
        pi = (FIXTURES / name / "public_inputs").read_bytes()
        assert len(pi) == 9 * 32, (name, len(pi))
        data[name] = (proof, pi)
    return data


def build_entries(data):
    """Return (scenario, kind, label, proof, public_inputs) tuples, deterministically."""
    rnd = random.Random(SEED)
    entries = []

    # Unmodified proofs are the positive controls. If bb ever rejects one of these,
    # the whole differential exercise is meaningless and the test will fail loudly.
    for name in SCENARIOS:
        proof, pi = data[name]
        entries.append((name, "control", "unmodified", proof, pi))

    # Single byte flips spread over the whole proof, including the first and last byte.
    for name in SCENARIOS:
        proof, pi = data[name]
        for i in range(10):
            offset = (i * len(proof)) // 10 if i < 10 else len(proof) - 1
            offset = min(offset, len(proof) - 1)
            mutant = bytearray(proof)
            mutant[offset] ^= 0x01
            entries.append((name, "flip_one", f"offset_{offset}", bytes(mutant), pi))

    # Small clusters of flipped bytes.
    for name in SCENARIOS:
        proof, pi = data[name]
        for i in range(5):
            mutant = bytearray(proof)
            for _ in range(2 + i):
                offset = rnd.randrange(len(mutant))
                mutant[offset] ^= bytes([1 + (i % 7)])[0]
            entries.append((name, "flip_many", f"count_{2 + i}", bytes(mutant), pi))

    # Zeroed and 0xff filled contiguous ranges.
    for name in SCENARIOS:
        proof, pi = data[name]
        for length in (1, 8, 32, 256, 1024):
            offset = (len(proof) - length) // 2
            mutant = bytearray(proof)
            mutant[offset:offset + length] = bytes(length)
            entries.append((name, "zero_range", f"len_{length}_at_{offset}", bytes(mutant), pi))
            mutant = bytearray(proof)
            mutant[offset:offset + length] = b"\xff" * length
            entries.append((name, "ff_range", f"len_{length}_at_{offset}", bytes(mutant), pi))

    # Truncated proofs and proofs with trailing bytes appended.
    for name in SCENARIOS:
        proof, pi = data[name]
        for length in (len(proof) - 1, 4096, 512, 64):
            entries.append((name, "truncate", f"len_{length}", proof[:length], pi))
        for extra in (1, 8, 32, 256):
            entries.append((name, "append", f"extra_{extra}", proof + bytes(extra), pi))

    # Proofs from one scenario paired with another scenario's public inputs.
    for i, name in enumerate(SCENARIOS):
        other = SCENARIOS[(i + 1) % len(SCENARIOS)]
        proof, _ = data[other]
        _, pi = data[name]
        entries.append((name, "cross_scenario", f"proof_from_{other}", proof, pi))

    # One public input bit flip per scenario, with the proof left untouched.
    for name in SCENARIOS:
        proof, pi = data[name]
        mutant = bytearray(pi)
        mutant[0] ^= 0x01
        entries.append((name, "public_input_flip", "first_word_bit_0", proof, bytes(mutant)))

    return entries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vk", required=True, help="Path to the bb verification key")
    args = parser.parse_args()
    vk = Path(args.vk).resolve()
    if not vk.is_file():
        parser.error(f"verification key not found: {vk}")

    data = base_data()
    entries = build_entries(data)
    mutants = sum(1 for e in entries if e[1] != "control")
    if mutants < 200:
        sys.exit(f"only {mutants} mutated proofs, need at least 200")

    OUT.mkdir(parents=True, exist_ok=True)
    manifest = {
        "description": "bb verify ground truth for mutated ERC-8380 proof fixtures",
        "seed": SEED,
        "target": TARGET,
        "nargo": tool_version("nargo", ["--version"]),
        "bb": tool_version("bb", ["--version"]),
        "vk_hash": "0x" + (vk.parent / "vk_hash").read_bytes().hex()
        if (vk.parent / "vk_hash").is_file() else None,
        "total": len(entries),
        "mutated": mutants,
        "entries": {},
    }

    for i, (scenario, kind, label, proof, pi) in enumerate(entries):
        ident = f"m{i:04d}"
        dest = OUT / ident
        dest.mkdir(parents=True, exist_ok=True)
        proof_path = dest / "proof"
        pi_path = dest / "public_inputs"
        proof_path.write_bytes(proof)
        pi_path.write_bytes(pi)
        status, output = bb_verdict(vk, proof_path, pi_path)
        accepted = status == 0
        record = {
            "scenario": scenario,
            "kind": kind,
            "label": label,
            "proof": f"test/fixtures/mutants/{ident}/proof",
            "public_inputs": f"test/fixtures/mutants/{ident}/public_inputs",
            "bb_status": status,
            "expected": accepted,
        }
        if accepted and kind != "control":
            record["bb_output"] = output[-300:]
        manifest["entries"][ident] = record
        if (i + 1) % 25 == 0 or i + 1 == len(entries):
            accepted_so_far = sum(1 for v in manifest["entries"].values() if v["expected"])
            print(f"{i + 1}/{len(entries)} checked, {accepted_so_far} accepted by bb", flush=True)

    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    accepted = [k for k, v in manifest["entries"].items() if v["expected"]]
    print(f"wrote {len(entries)} entries to {OUT}")
    print(f"bb accepted {len(accepted)} entries: {', '.join(accepted)}")


if __name__ == "__main__":
    main()
