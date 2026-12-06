// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.0;

import {Test} from "forge-std/Test.sol";
import {HonkVerifier} from "../../src/verifier/HonkVerifier.sol";

/// @notice End-to-end check of the bb-generated UltraHonk verifier against a real proof
///         produced from noir/nullifier by script/gen_proofs.sh.
contract RealProofTest is Test {
    uint256 internal constant NUM_PUBLIC_INPUTS = 9;

    HonkVerifier internal verifier;
    bytes internal proof;
    bytes32[] internal inputs;

    function setUp() public {
        verifier = new HonkVerifier();
        proof = vm.readFileBinary(string.concat(vm.projectRoot(), "/test/fixtures/valid/proof"));
        bytes memory raw =
            vm.readFileBinary(string.concat(vm.projectRoot(), "/test/fixtures/valid/public_inputs"));
        require(raw.length == NUM_PUBLIC_INPUTS * 32, "public_inputs fixture has wrong length");

        inputs = new bytes32[](NUM_PUBLIC_INPUTS);
        for (uint256 i = 0; i < NUM_PUBLIC_INPUTS; i++) {
            bytes32 word;
            assembly {
                word := mload(add(add(raw, 32), mul(i, 32)))
            }
            inputs[i] = word;
        }
    }

    /// @dev Returns true if verify accepts, false if it returns false or reverts.
    function _accepts(bytes memory p, bytes32[] memory pi) internal view returns (bool) {
        try verifier.verify(p, pi) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }

    function test_RealProof_Verifies() public view {
        assertTrue(verifier.verify(proof, inputs));
    }

    /// @dev Public inputs in spec order:
    ///      0 capabilityCommitment, 1 agentId, 2 homeChainId, 3 homeDomainId,
    ///      4 capabilityIndex, 5 actionCommitment, 6 executor, 7 expiry, 8 nullifier.
    function test_RealProof_FlippedPublicInputRejected() public view {
        for (uint256 i = 0; i < NUM_PUBLIC_INPUTS; i++) {
            bytes32[] memory tampered = inputs;
            tampered[i] = tampered[i] ^ bytes32(uint256(0x01));
            assertFalse(_accepts(proof, tampered), string.concat("public input accepted: index ", vm.toString(i)));
        }
    }

    function test_RealProof_FlippedProofByteRejected() public view {
        bytes memory tampered = proof;
        tampered[tampered.length / 2] = tampered[tampered.length / 2] ^ bytes1(0x01);
        assertFalse(_accepts(tampered, inputs), "tampered proof accepted");
    }
}
