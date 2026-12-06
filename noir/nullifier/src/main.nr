// SPDX-License-Identifier: CC0-1.0

mod hash;
mod diff_vectors;

/// Nullifier and capability commitment relation for ERC-8380.
///
/// Public inputs, in order (nine total, matching the Solidity and spec encoding):
///   [0] capability_commitment
///   [1] agent_id
///   [2] home_chain_id
///   [3] home_domain_id
///   [4] capability_index
///   [5] action_commitment
///   [6] executor (160 bit address, left padded)
///   [7] expiry
///   [8] nullifier
///
/// Private witness: salt (32 bytes). The circuit proves that nullifier and capability_commitment
/// are the truncated keccak256 hashes of the salt and the public fields. Every public input is
/// range checked so that it is a canonical value inside the BN254 field.
fn main(
    salt: [u8; 32],
    capability_commitment: pub Field,
    agent_id: pub Field,
    home_chain_id: pub Field,
    home_domain_id: pub Field,
    capability_index: pub Field,
    action_commitment: pub Field,
    executor: pub Field,
    expiry: pub Field,
    nullifier: pub Field,
) {
    capability_commitment.assert_max_bit_size::<248>();
    agent_id.assert_max_bit_size::<248>();
    home_chain_id.assert_max_bit_size::<248>();
    home_domain_id.assert_max_bit_size::<248>();
    capability_index.assert_max_bit_size::<248>();
    action_commitment.assert_max_bit_size::<248>();
    executor.assert_max_bit_size::<160>();
    expiry.assert_max_bit_size::<248>();
    nullifier.assert_max_bit_size::<248>();

    assert(nullifier == hash::nullifier(salt));
    assert(
        capability_commitment
            == hash::capability_commitment(
                salt, agent_id, home_chain_id, home_domain_id, capability_index, action_commitment,
                executor, expiry,
            ),
    );
}

// Known vectors, computed independently with python3 (int(keccak(preimage)) >> 8) and cast keccak.
global SALT_ONE: [u8; 32] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
];
global SALT_FF: [u8; 32] = [0xff; 32];
global NULLIFIER_ONE: Field = 0x003d81470ea9019f7bd6e9b9db3b00c86cbbd859911baae0b00cec3ab6fa7745;
global NULLIFIER_FF: Field = 0x00bed486e5e746d0e6f47d8c7182f6414ce3b1870341fefffc1be585a3999100;
global COMMITMENT_ONE: Field = 0x00e01a705978e98cda5324d30a98330b96d8b55d21240fb0904c611dd62cb654;
global AGENT_ID: Field = 1;
global HOME_CHAIN_ID: Field = 10;
global HOME_DOMAIN_ID: Field = 2;
global CAPABILITY_INDEX: Field = 3;
global ACTION_COMMITMENT: Field = 0x1234abcd;
global EXECUTOR: Field = 0xabcdef0123456789abcdef0123456789abcdef01;
global EXPIRY: Field = 1700000000;

#[test]
fn test_nullifier_known_vector() {
    assert(hash::nullifier(SALT_ONE) == NULLIFIER_ONE);
}

#[test]
fn test_nullifier_high_byte_salt() {
    assert(hash::nullifier(SALT_FF) == NULLIFIER_FF);
}

#[test]
fn test_commitment_known_vector() {
    let c = hash::capability_commitment(
        SALT_ONE, AGENT_ID, HOME_CHAIN_ID, HOME_DOMAIN_ID, CAPABILITY_INDEX, ACTION_COMMITMENT,
        EXECUTOR, EXPIRY,
    );
    assert(c == COMMITMENT_ONE);
}

#[test]
fn test_main_valid_witness() {
    main(
        SALT_ONE, COMMITMENT_ONE, AGENT_ID, HOME_CHAIN_ID, HOME_DOMAIN_ID, CAPABILITY_INDEX,
        ACTION_COMMITMENT, EXECUTOR, EXPIRY, NULLIFIER_ONE,
    );
}

#[test]
fn test_main_valid_witness_high_byte_salt() {
    let c = hash::capability_commitment(
        SALT_FF, AGENT_ID, HOME_CHAIN_ID, HOME_DOMAIN_ID, CAPABILITY_INDEX, ACTION_COMMITMENT,
        EXECUTOR, EXPIRY,
    );
    main(
        SALT_FF, c, AGENT_ID, HOME_CHAIN_ID, HOME_DOMAIN_ID, CAPABILITY_INDEX, ACTION_COMMITMENT,
        EXECUTOR, EXPIRY, NULLIFIER_FF,
    );
}

#[test(should_fail)]
fn test_wrong_salt_fails() {
    main(
        SALT_FF, COMMITMENT_ONE, AGENT_ID, HOME_CHAIN_ID, HOME_DOMAIN_ID, CAPABILITY_INDEX,
        ACTION_COMMITMENT, EXECUTOR, EXPIRY, NULLIFIER_ONE,
    );
}

#[test(should_fail)]
fn test_wrong_nullifier_fails() {
    main(
        SALT_ONE, COMMITMENT_ONE, AGENT_ID, HOME_CHAIN_ID, HOME_DOMAIN_ID, CAPABILITY_INDEX,
        ACTION_COMMITMENT, EXECUTOR, EXPIRY, NULLIFIER_FF,
    );
}

#[test(should_fail)]
fn test_wrong_executor_fails() {
    main(
        SALT_ONE, COMMITMENT_ONE, AGENT_ID, HOME_CHAIN_ID, HOME_DOMAIN_ID, CAPABILITY_INDEX,
        ACTION_COMMITMENT, EXECUTOR + 1, EXPIRY, NULLIFIER_ONE,
    );
}

#[test(should_fail)]
fn test_wrong_expiry_fails() {
    main(
        SALT_ONE, COMMITMENT_ONE, AGENT_ID, HOME_CHAIN_ID, HOME_DOMAIN_ID, CAPABILITY_INDEX,
        ACTION_COMMITMENT, EXECUTOR, EXPIRY + 1, NULLIFIER_ONE,
    );
}

#[test(should_fail)]
fn test_wrong_agent_id_fails() {
    main(
        SALT_ONE, COMMITMENT_ONE, AGENT_ID + 1, HOME_CHAIN_ID, HOME_DOMAIN_ID, CAPABILITY_INDEX,
        ACTION_COMMITMENT, EXECUTOR, EXPIRY, NULLIFIER_ONE,
    );
}

#[test(should_fail)]
fn test_public_input_at_least_2_pow_248_fails() {
    let too_big: Field = 0x0100000000000000000000000000000000000000000000000000000000000000;
    main(
        SALT_ONE, COMMITMENT_ONE, too_big, HOME_CHAIN_ID, HOME_DOMAIN_ID, CAPABILITY_INDEX,
        ACTION_COMMITMENT, EXECUTOR, EXPIRY, NULLIFIER_ONE,
    );
}
