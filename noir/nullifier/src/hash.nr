// SPDX-License-Identifier: CC0-1.0

use keccak256::keccak256;

// Domain tags, equal to keccak256("ERC-8380/nullifier/v1") and keccak256("ERC-8380/capability/v1").
global NULLIFIER_TAG: [u8; 32] = [
    0x1f, 0xad, 0xad, 0x8e, 0x79, 0x12, 0x57, 0xd6, 0x50, 0x59, 0x38, 0xce, 0x86, 0xd6, 0xd4, 0x18,
    0xfe, 0xa1, 0xbd, 0x75, 0x31, 0x7c, 0x83, 0x1a, 0xd4, 0xb4, 0xec, 0x26, 0x1b, 0x6b, 0x0a, 0xa2,
];
global CAPABILITY_TAG: [u8; 32] = [
    0xd1, 0xfd, 0x6f, 0x4d, 0x38, 0x7b, 0xb7, 0xe6, 0x80, 0x94, 0x17, 0xeb, 0x8b, 0xbf, 0x51, 0xc8,
    0x04, 0x38, 0x62, 0x7a, 0xd2, 0x8a, 0x29, 0x9d, 0xea, 0x1c, 0x17, 0x27, 0x18, 0x6d, 0xf4, 0x23,
];

/// Keep the first 31 bytes of a 32 byte keccak digest, read as a big endian integer.
/// This equals digest >> 8, so the result is always below 2^248 and fits the BN254 field.
fn truncate_248(digest: [u8; 32]) -> Field {
    let mut acc: Field = 0;
    for i in 0..31 {
        acc = acc * 256 + digest[i] as Field;
    }
    acc
}

/// nullifier = truncate_248(keccak256(NULLIFIER_TAG || salt))
pub fn nullifier(salt: [u8; 32]) -> Field {
    let mut preimage = [0 as u8; 64];
    for i in 0..32 {
        preimage[i] = NULLIFIER_TAG[i];
        preimage[32 + i] = salt[i];
    }
    truncate_248(keccak256(preimage, 64))
}

/// capabilityCommitment = truncate_248(keccak256(CAPABILITY_TAG || salt || agentId || homeChainId
///   || homeDomainId || capabilityIndex || actionCommitment || executor || expiry))
/// Every Field is encoded as a 32 byte big endian word, executor left padded.
pub fn capability_commitment(
    salt: [u8; 32],
    agent_id: Field,
    home_chain_id: Field,
    home_domain_id: Field,
    capability_index: Field,
    action_commitment: Field,
    executor: Field,
    expiry: Field,
) -> Field {
    let words: [Field; 7] = [
        agent_id,
        home_chain_id,
        home_domain_id,
        capability_index,
        action_commitment,
        executor,
        expiry,
    ];
    let mut preimage = [0 as u8; 288];
    for i in 0..32 {
        preimage[i] = CAPABILITY_TAG[i];
        preimage[32 + i] = salt[i];
    }
    for j in 0..7 {
        let word = words[j].to_be_bytes::<32>();
        for i in 0..32 {
            preimage[64 + 32 * j + i] = word[i];
        }
    }
    truncate_248(keccak256(preimage, 288))
}
