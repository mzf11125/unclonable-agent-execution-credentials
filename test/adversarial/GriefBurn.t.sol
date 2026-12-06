// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.0;

import {Fixtures} from "../helpers/Fixtures.sol";
import {UnclonableCredentialGuard} from "src/UnclonableCredentialGuard.sol";
import {IUnclonableCredential} from "src/interfaces/IUnclonableCredential.sol";

/// @notice Adversarial vectors from ethereum-magicians.org/t/29274, adapted to the Capability
///         struct. These run against the non-normative separable Guard and show the grief burn is
///         open: `consume` requires no issuance and the nullifier is action-independent, so a clone
///         that holds the salt can burn the capability on an action of its choosing.
contract AdversarialGriefBurnTest is Fixtures {
    UnclonableCredentialGuard internal guard;

    function setUp() public {
        _deployCore(address(this));
        guard = new UnclonableCredentialGuard(address(verifier), address(domainRegistry));
    }

    /// The clone spends the credential on a null action. The honest agent's real task can then never
    /// run. Nothing was replayed and the at-most-once guarantee held perfectly. The deployment lost.
    function test_GriefBurn_OnNullAction_KillsTheCapability() public {
        IUnclonableCredential.Capability memory grief = _capFor(SALT_A, 0, bytes32(0));
        vm.prank(EXECUTOR);
        guard.consume(grief, _proof("grief_idx0"));
        assertTrue(guard.isConsumed(grief.nullifier), "clone burned the nullifier");

        IUnclonableCredential.Capability memory honest = _capFor(SALT_A, 0, ACTION_42);
        assertEq(honest.nullifier, grief.nullifier, "same salt, same nullifier, different action");
        vm.prank(EXECUTOR);
        vm.expectRevert(bytes("UAC: already spent"));
        guard.consume(honest, _proof("action42_idx0"));
    }

    /// Recovery has no stated path. Once an index is burned it stays burned, so the only way back is
    /// the next index. This is the rule the spec is missing, written down.
    function test_RecoveryAfterGriefBurn_RequiresNextIndex() public {
        vm.prank(EXECUTOR);
        guard.consume(_capFor(SALT_A, 0, bytes32(0)), _proof("grief_idx0"));

        IUnclonableCredential.Capability memory retry = _capFor(SALT_A, 0, ACTION_42);
        vm.prank(EXECUTOR);
        vm.expectRevert(bytes("UAC: already spent"));
        guard.consume(retry, _proof("action42_idx0"));

        IUnclonableCredential.Capability memory reissued = _capFor(SALT_B, 1, ACTION_42);
        vm.prank(EXECUTOR);
        guard.consume(reissued, _proof("unit_idx1"));
        assertTrue(guard.isConsumed(reissued.nullifier), "capability replaced at the next index, never the burned one");
    }

    /// At most once with no ordering. Two identical spends, exactly one lands, and the Guard cannot
    /// rank a clone against the original: same salt, same agentId, same executor.
    function test_Race_ExactlyOneLands_OrderUnspecified() public {
        IUnclonableCredential.Capability memory cap = _capFor(SALT_A, 0, ACTION_42);
        uint256 landed;
        vm.prank(EXECUTOR);
        try guard.consume(cap, _proof("action42_idx0")) {
            landed++;
        } catch {}
        vm.prank(EXECUTOR);
        try guard.consume(cap, _proof("action42_idx0")) {
            landed++;
        } catch {}
        assertEq(landed, 1, "exactly one execution, ordering not determined by the Guard");
    }
}
