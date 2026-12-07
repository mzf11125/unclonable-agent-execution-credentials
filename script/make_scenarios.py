#!/usr/bin/env python3
"""Write one Prover_<name>.toml per test scenario in noir/nullifier.

Every value is computed here, independently of Solidity and of the circuit:
  nullifier            = int(keccak(NULLIFIER_TAG || salt)) >> 8
  capabilityCommitment = int(keccak(CAPABILITY_TAG || salt || 7 words)) >> 8
  actionCommitment     = int(keccak(abi.encode(target, callData))) >> 8
Hashing uses `cast keccak`. Usage: script/make_scenarios.py <noir_dir>
"""
import subprocess
import sys
from pathlib import Path

NULLIFIER_TAG = "ERC-8380/nullifier/v1"
CAPABILITY_TAG = "ERC-8380/capability/v1"

# Fixed test constants shared with test/helpers/Fixtures.sol.
TARGET = 0x000000000000000000000000000000000000C0DE
RUN_CALLDATA = bytes.fromhex("c0406226")  # run()
EXECUTOR = 0x000000000000000000000000000000000000BEEF
CHAIN_ID = 11155111
EXPIRY = 1800000000
SALT_A = 10  # 0x..0a
SALT_B = 11  # 0x..0b


def kec_hex(hex_data: str) -> str:
    out = subprocess.run(["cast", "keccak", "0x" + hex_data], capture_output=True, text=True, check=True)
    return out.stdout.strip()[2:]


def kec_text(text: str) -> str:
    out = subprocess.run(["cast", "keccak", text], capture_output=True, text=True, check=True)
    return out.stdout.strip()[2:]


def word(x: int) -> str:
    assert 0 <= x < 2**256
    return format(x, "064x")


def salt_hex(salt: int) -> str:
    return word(salt)


def nullifier(salt: int) -> int:
    return int(kec_hex(kec_text(NULLIFIER_TAG) + salt_hex(salt)), 16) >> 8


def commitment(salt, agent, chain, domain, idx, action, executor, expiry) -> int:
    pre = (kec_text(CAPABILITY_TAG) + salt_hex(salt) + word(agent) + word(chain)
           + word(domain) + word(idx) + word(action) + word(executor) + word(expiry))
    assert len(pre) == 288 * 2
    return int(kec_hex(pre), 16) >> 8


def action_for_call(target: int, data: bytes) -> int:
    # abi.encode(address, bytes): head = address, offset 0x40; tail = length, padded data.
    padded = data.hex().ljust(((len(data) + 31) // 32) * 64, "0")
    enc = word(target) + word(0x40) + word(len(data)) + padded
    return int(kec_hex(enc), 16) >> 8


def salt_bytes(salt: int) -> list:
    return list(salt.to_bytes(32, "big"))


SCENARIOS = {
    # Name: (salt, agent, chain, domain, index, action, executor, expiry)
    "coupled_idx0": (SALT_A, 1, CHAIN_ID, 1, 0, action_for_call(TARGET, RUN_CALLDATA), EXECUTOR, EXPIRY),
    "coupled_idx1": (SALT_B, 1, CHAIN_ID, 1, 1, action_for_call(TARGET, RUN_CALLDATA), EXECUTOR, EXPIRY),
    "unit_idx1": (SALT_B, 1, CHAIN_ID, 1, 1, 0x42, EXECUTOR, EXPIRY),
    "action42_idx0": (SALT_A, 1, CHAIN_ID, 1, 0, 0x42, EXECUTOR, EXPIRY),
    "grief_idx0": (SALT_A, 1, CHAIN_ID, 1, 0, 0, EXECUTOR, EXPIRY),
}


def write_prover(path: Path, salt, agent, chain, domain, idx, action, executor, expiry):
    n = nullifier(salt)
    c = commitment(salt, agent, chain, domain, idx, action, executor, expiry)
    lines = [
        "salt = [" + ", ".join(str(b) for b in salt_bytes(salt)) + "]",
        f'capability_commitment = "0x{word(c)}"',
        f'agent_id = "0x{word(agent).lstrip("0") or "0"}"',
        f'home_chain_id = "0x{word(chain).lstrip("0") or "0"}"',
        f'home_domain_id = "0x{word(domain).lstrip("0") or "0"}"',
        f'capability_index = "0x{word(idx).lstrip("0") or "0"}"',
        f'action_commitment = "0x{word(action).lstrip("0") or "0"}"',
        f'executor = "0x{word(executor)[24:]}"',
        f'expiry = "0x{word(expiry).lstrip("0")}"',
        f'nullifier = "0x{word(n)}"',
    ]
    path.write_text("\n".join(lines) + "\n")
    return n, c


def main():
    noir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("noir/nullifier")
    for name, params in SCENARIOS.items():
        path = noir / f"Prover_{name}.toml"
        n, c = write_prover(path, *params)
        print(f"{name}: nullifier=0x{word(n)} commitment=0x{word(c)} action=0x{word(params[5])} -> {path}")


if __name__ == "__main__":
    main()
