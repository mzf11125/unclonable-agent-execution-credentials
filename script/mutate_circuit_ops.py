#!/usr/bin/env python3
"""Mutation operators for noir/nullifier. Usage:
  mutate_circuit_ops.py list                 print mutant ids, one per line
  mutate_circuit_ops.py apply <dir> <id>     apply one mutant to the circuit copy in <dir>
"""
import re
import sys
from pathlib import Path

WORDS = ["agent_id", "home_chain_id", "home_domain_id", "capability_index", "action_commitment",
         "executor", "expiry"]
BIT_FIELDS = ["capability_commitment", "agent_id", "home_chain_id", "home_domain_id",
              "capability_index", "action_commitment", "executor", "expiry", "nullifier"]


def ids():
    out = [f"main:drop_bitcheck_{f}" for f in BIT_FIELDS]
    out += [f"hash:zero_word_{w}" for w in WORDS]
    out += [f"hash:swap_words_{WORDS[i]}_{WORDS[i + 1]}" for i in range(6)]
    out += ["hash:flip_nullifier_tag_byte", "hash:flip_capability_tag_byte"]
    out += ["hash:truncate_30", "hash:truncate_32", "hash:truncate_skip_first_byte"]
    out += ["main:drop_nullifier_assert", "main:drop_commitment_assert"]
    out += ["hash:nullifier_len_63", "hash:commitment_len_287"]
    out += ["hash:commitment_uses_nullifier_tag", "hash:nullifier_uses_capability_tag",
            "hash:commitment_drops_salt", "hash:nullifier_drops_salt"]
    return out


def sub1(text, old, new):
    assert text.count(old) == 1, (old, text.count(old))
    return text.replace(old, new)


def apply(d, mid):
    main = Path(d, "src/main.nr")
    hsh = Path(d, "src/hash.nr")
    m, h = main.read_text(), hsh.read_text()
    kind, name = mid.split(":", 1)
    if name.startswith("drop_bitcheck_"):
        f = name[len("drop_bitcheck_"):]
        m = re.sub(rf"^    {f}\.assert_max_bit_size::<\d+>\(\);\n", "", m, count=1, flags=re.M)
        assert "assert_max_bit_size" in m and m.count("assert_max_bit_size") == 8
    elif name.startswith("zero_word_"):
        w = name[len("zero_word_"):]
        h = sub1(h, f"        {w},\n    ];", f"        0,\n    ];") if w == "expiry" else \
            re.sub(rf"(let words: \[Field; 7\] = \[\n(?:        \w+,\n)*?)        {w},\n", r"\1        0,\n", h, count=1)
    elif name.startswith("swap_words_"):
        i = next(k for k in range(6) if name == f"swap_words_{WORDS[k]}_{WORDS[k + 1]}")
        a, b = WORDS[i], WORDS[i + 1]
        h = sub1(h, f"        {a},\n        {b},\n", f"        {b},\n        {a},\n")
    elif name == "flip_nullifier_tag_byte":
        h = sub1(h, "0x1f, 0xad,", "0x1e, 0xad,")
    elif name == "flip_capability_tag_byte":
        h = sub1(h, "0xd1, 0xfd,", "0xd0, 0xfd,")
    elif name == "truncate_30":
        h = sub1(h, "for i in 0..31 {\n        acc", "for i in 0..30 {\n        acc")
    elif name == "truncate_32":
        h = sub1(h, "for i in 0..31 {\n        acc", "for i in 0..32 {\n        acc")
    elif name == "truncate_skip_first_byte":
        h = sub1(h, "acc * 256 + digest[i] as Field", "acc * 256 + digest[i + 1] as Field")
    elif name == "drop_nullifier_assert":
        m = sub1(m, "    assert(nullifier == hash::nullifier(salt));\n", "")
    elif name == "drop_commitment_assert":
        m = re.sub(r"    assert\(\n        capability_commitment\n.*?\n    \);\n", "", m, count=1, flags=re.S)
        assert "hash::capability_commitment(" not in m.split("// Known vectors")[0]
    elif name == "nullifier_len_63":
        h = sub1(h, "keccak256(preimage, 64)", "keccak256(preimage, 63)")
    elif name == "commitment_len_287":
        h = sub1(h, "keccak256(preimage, 288)", "keccak256(preimage, 287)")
    elif name == "commitment_uses_nullifier_tag":
        h = sub1(h, "preimage[i] = CAPABILITY_TAG[i];", "preimage[i] = NULLIFIER_TAG[i];")
    elif name == "nullifier_uses_capability_tag":
        h = sub1(h, "preimage[i] = NULLIFIER_TAG[i];", "preimage[i] = CAPABILITY_TAG[i];")
    elif name == "commitment_drops_salt":
        h = sub1(h, "        preimage[i] = CAPABILITY_TAG[i];\n        preimage[32 + i] = salt[i];",
                 "        preimage[i] = CAPABILITY_TAG[i];")
    elif name == "nullifier_drops_salt":
        h = sub1(h, "        preimage[i] = NULLIFIER_TAG[i];\n        preimage[32 + i] = salt[i];",
                 "        preimage[i] = NULLIFIER_TAG[i];")
    else:
        raise SystemExit(f"unknown mutant {mid}")
    assert (m, h) != (main.read_text(), hsh.read_text()), f"mutant {mid} changed nothing"
    main.write_text(m)
    hsh.write_text(h)


if __name__ == "__main__":
    if sys.argv[1] == "list":
        print("\n".join(ids()))
    else:
        apply(sys.argv[2], sys.argv[3])
