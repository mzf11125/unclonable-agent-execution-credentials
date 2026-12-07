// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.0;

import {Fixtures} from "../helpers/Fixtures.sol";
import {CoupledCredentialGuard} from "src/CoupledCredentialGuard.sol";
import {IUnclonableCredential} from "src/interfaces/IUnclonableCredential.sol";
import {HonkVerifier} from "src/verifier/HonkVerifier.sol";
import {HonkVerifierAdapter} from "src/verifier/HonkVerifierAdapter.sol";

/// @notice End-to-end check of the bb-generated UltraHonk verifier, behind the bool-returning
///         adapter, against real proofs produced from noir/nullifier by script/gen_proofs.sh.
contract RealProofTest is Fixtures {
    uint256 internal constant NUM_PUBLIC_INPUTS = 9;
    address internal constant ORCHESTRATOR = address(0xA11CE);

    bytes internal proof;
    bytes32[] internal inputs;

    function setUp() public {
        _deployCore(ORCHESTRATOR);
        proof = _proof("valid");
        inputs = _loadPublicInputs("valid");
        require(inputs.length == NUM_PUBLIC_INPUTS, "wrong public input count");
    }

    /// @dev Returns true if verify accepts, false if it returns false.
    function _accepts(bytes memory p, bytes32[] memory pi) internal view returns (bool) {
        return verifier.verify(p, pi);
    }

    function test_RealProof_Verifies() public view {
        assertTrue(verifier.verify(proof, inputs));
    }

    /// @dev Gas of one valid verify through the adapter. This is the figure the adapter's gas cap has
    ///      to stay above. The proof and inputs are copied from storage to memory first, because
    ///      reading the 8 KB proof from storage costs about half a million gas more and a real
    ///      caller passes calldata, not storage.
    function test_RealProof_VerifyGasWithinCap() public {
        bytes memory p = proof;
        bytes32[] memory pi = inputs;
        uint256 before = gasleft();
        bool ok = verifier.verify(p, pi);
        uint256 used = before - gasleft();
        emit log_named_uint("valid verify gas through the adapter", used);
        assertTrue(ok);
        assertGt(used, 1_000_000, "verify cost fell, update the documented figure");
        assertLt(used, 2_000_000, "verify cost rose, update the documented figure");
        assertLt(used, verifier.VERIFIER_GAS_CAP(), "a valid proof must fit under the cap");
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

    /// @dev A real proof consumed through the normative Guard, whose verifier is the adapter over
    ///      a freshly deployed HonkVerifier. The action is run() on TARGET, so the call succeeds.
    function test_RealProof_ThroughCoupledGuard() public {
        CoupledCredentialGuard guard = new CoupledCredentialGuard(
            address(new HonkVerifierAdapter(address(new HonkVerifier()))), address(domainRegistry)
        );
        IUnclonableCredential.Capability memory cap = _capFor(SALT_A, 0, _runAction());
        vm.prank(ORCHESTRATOR);
        guard.issue(cap.capabilityCommitment, cap.agentId, cap.homeDomainId, cap.capabilityIndex);
        vm.prank(EXECUTOR);
        guard.execute(cap, _proof("coupled_idx0"), TARGET, RUN_CALLDATA);
        assertTrue(guard.isConsumed(cap.nullifier));
    }
}
