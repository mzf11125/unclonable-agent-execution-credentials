// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.0;

import {Fixtures} from "../helpers/Fixtures.sol";
import {IUnclonableCredential} from "src/interfaces/IUnclonableCredential.sol";
import {UnclonableCredentialGuard} from "src/UnclonableCredentialGuard.sol";
import {HonkVerifierAdapter} from "src/verifier/HonkVerifierAdapter.sol";
import {HonkVerifier} from "src/verifier/HonkVerifier.sol";
import {CapabilityCommitment} from "src/libraries/CapabilityCommitment.sol";

contract UnclonableCredentialGuardTest is Fixtures {
    UnclonableCredentialGuard internal guard;

    function setUp() public {
        _deployCore(address(this));
        guard = new UnclonableCredentialGuard(address(verifier), address(domainRegistry));
    }

    function _unitCap() internal pure returns (IUnclonableCredential.Capability memory) {
        return _capFor(SALT_B, 1, ACTION_42);
    }

    function test_HappyPath() public {
        IUnclonableCredential.Capability memory cap = _unitCap();
        vm.prank(EXECUTOR);
        guard.consume(cap, _proof("unit_idx1"));
        assertTrue(guard.isConsumed(cap.nullifier));
    }

    function test_DoubleSpend_Reverts() public {
        IUnclonableCredential.Capability memory cap = _unitCap();
        vm.prank(EXECUTOR);
        guard.consume(cap, _proof("unit_idx1"));
        vm.prank(EXECUTOR);
        vm.expectRevert("UAC: already spent");
        guard.consume(cap, _proof("unit_idx1"));
    }

    function test_CloneReplay_Reverts() public {
        vm.prank(address(0xdead));
        vm.expectRevert("UAC: executor mismatch");
        guard.consume(_unitCap(), _proof("unit_idx1"));
    }

    function test_WrongChain_Reverts() public {
        IUnclonableCredential.Capability memory cap = _unitCap();
        cap.homeChainId = 2;
        vm.prank(EXECUTOR);
        vm.expectRevert("UAC: wrong chain");
        guard.consume(cap, _proof("unit_idx1"));
    }

    function test_Expired_Reverts() public {
        vm.warp(EXPIRY + 1);
        vm.prank(EXECUTOR);
        vm.expectRevert("UAC: expired");
        guard.consume(_unitCap(), _proof("unit_idx1"));
    }

    function test_ExecutorMismatch_Reverts() public {
        IUnclonableCredential.Capability memory cap = _unitCap();
        cap.executor = address(0xCAFE);
        vm.prank(EXECUTOR);
        vm.expectRevert("UAC: executor mismatch");
        guard.consume(cap, _proof("unit_idx1"));
    }

    /// @dev The normative Guard has no relayed path. A relayer holding a valid capability and a
    ///      valid proof still cannot burn it, because check 4 is a strict sender equality. This
    ///      pins that behaviour so a future relayed extension has to be added deliberately rather
    ///      than by accident.
    function test_RelayedSubmit_Reverts() public {
        IUnclonableCredential.Capability memory cap = _unitCap();
        vm.prank(address(0xbeef01));
        vm.expectRevert("UAC: executor mismatch");
        guard.consume(cap, _proof("unit_idx1"));
        assertFalse(guard.isConsumed(cap.nullifier));
    }

    function test_FrontRun_LiftedProof_Reverts() public {
        vm.prank(address(0x999));
        vm.expectRevert("UAC: executor mismatch");
        guard.consume(_unitCap(), _proof("unit_idx1"));
    }

    function test_UnregisteredDomain_Reverts() public {
        IUnclonableCredential.Capability memory cap = _unitCap();
        cap.homeDomainId = 2;
        vm.prank(EXECUTOR);
        vm.expectRevert("UAC: domain invalid");
        guard.consume(cap, _proof("unit_idx1"));
    }

    /// @dev Real proof through a Guard whose verifier is a freshly deployed adapter over HonkVerifier.
    function test_Composition_RealProofThroughAdapter() public {
        HonkVerifierAdapter adapter = new HonkVerifierAdapter(address(new HonkVerifier()));
        UnclonableCredentialGuard composed = new UnclonableCredentialGuard(address(adapter), address(domainRegistry));
        IUnclonableCredential.Capability memory cap = _unitCap();
        vm.prank(EXECUTOR);
        composed.consume(cap, _proof("unit_idx1"));
        assertTrue(composed.isConsumed(cap.nullifier));
    }

    /// @dev Independent vectors. The literals come from python3 (int(keccak(preimage)) >> 8) and
    ///      cast keccak, not from the library, so a drifted tag or truncation fails here.
    function test_IndependentVectors() public pure {
        assertEq(
            CapabilityCommitment.NULLIFIER_TAG,
            bytes32(0x1fadad8e791257d6505938ce86d6d418fea1bd75317c831ad4b4ec261b6b0aa2),
            "NULLIFIER_TAG"
        );
        assertEq(
            CapabilityCommitment.CAPABILITY_TAG,
            bytes32(0xd1fd6f4d387bb7e6809417eb8bbf51c80438627ad28a299dea1c1727186df423),
            "CAPABILITY_TAG"
        );
        assertEq(
            CapabilityCommitment.computeNullifier(bytes32(uint256(1))),
            bytes32(0x003d81470ea9019f7bd6e9b9db3b00c86cbbd859911baae0b00cec3ab6fa7745),
            "nullifier(salt=1)"
        );
        assertEq(
            CapabilityCommitment.computeNullifier(bytes32(type(uint256).max)),
            bytes32(0x00bed486e5e746d0e6f47d8c7182f6414ce3b1870341fefffc1be585a3999100),
            "nullifier(salt=0xff..ff)"
        );
        uint256 executorWord = 0x00abcdef0123456789abcdef0123456789abcdef01;
        assertEq(
            CapabilityCommitment.computeCapabilityCommitment(
                bytes32(uint256(1)), 1, 10, 2, 3, bytes32(uint256(0x1234abcd)),
                address(uint160(executorWord)), 1700000000
            ),
            bytes32(0x00e01a705978e98cda5324d30a98330b96d8b55d21240fb0904c611dd62cb654),
            "commitment vector"
        );
    }

    /// @dev Every fixture's stored public inputs must equal what the library builds for the same
    ///      capability. Otherwise a proof and its Solidity expectation silently disagree.
    function test_FixtureParity() public view {
        _assertFixture("unit_idx1", _unitCap());
        _assertFixture("action42_idx0", _capFor(SALT_A, 0, ACTION_42));
        _assertFixture("grief_idx0", _capFor(SALT_A, 0, bytes32(0)));
        _assertFixture("coupled_idx0", _capFor(SALT_A, 0, _runAction()));
        _assertFixture("coupled_idx1", _capFor(SALT_B, 1, _runAction()));
    }

    function _assertFixture(string memory scenario, IUnclonableCredential.Capability memory cap) internal view {
        bytes32[] memory stored = _loadPublicInputs(scenario);
        bytes32[] memory built = _publicInputs(cap);
        for (uint256 i = 0; i < 9; i++) {
            assertEq(stored[i], built[i], string.concat("fixture ", scenario, " public input mismatch"));
        }
    }
}
