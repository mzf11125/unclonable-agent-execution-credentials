// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.0;

import {Fixtures} from "../helpers/Fixtures.sol";
import {CoupledCredentialGuard} from "src/CoupledCredentialGuard.sol";
import {IUnclonableCredential} from "src/interfaces/IUnclonableCredential.sol";
import {CapabilityCommitment} from "src/libraries/CapabilityCommitment.sol";

/// @dev A trivial action target so "the action ran" is observable on chain. Deployed at the fixed
///      address Fixtures.TARGET with vm.etch, because the proof binds the target's address.
contract MockTarget {
    uint256 public runs;

    function run() external {
        runs++;
    }
}

/// @notice The adversarial vectors against the coupled design. The action is a real (target,
///         callData) call whose commitment is truncate(keccak(abi.encode(target, callData))), so the
///         proof binds the exact action the Guard performs. Every test that reaches the verifier
///         accepts or rejects a real UltraHonk proof.
contract CoupledCredentialGuardTest is Fixtures {
    address internal constant ORCHESTRATOR = address(0xA11CE);
    bytes32 internal constant SALT_C = bytes32(uint256(12));
    bytes32 internal constant SALT_D = bytes32(uint256(13));

    CoupledCredentialGuard internal guard;

    function setUp() public {
        _deployCore(ORCHESTRATOR);
        guard = new CoupledCredentialGuard(address(verifier), address(domainRegistry));
        vm.etch(TARGET, type(MockTarget).runtimeCode);
    }

    function _issue(IUnclonableCredential.Capability memory cap) internal {
        vm.prank(domainRegistry.orchestratorOf(cap.homeDomainId));
        guard.issue(cap.capabilityCommitment, cap.agentId, cap.homeDomainId, cap.capabilityIndex);
    }

    function _runs() internal view returns (uint256) {
        return MockTarget(TARGET).runs();
    }

    /// The grief burn is closed. A clone cannot consume the capability on an unissued action, so it
    /// cannot destroy it on an action of its choosing, and the honest action still runs.
    function test_Coupled_GriefOnUnissuedAction_Reverts() public {
        IUnclonableCredential.Capability memory honest = _capFor(SALT_A, 0, _runAction());
        _issue(honest);

        MockTarget other = new MockTarget();
        bytes32 otherAction = CapabilityCommitment.computeActionCommitment(address(other), RUN_CALLDATA);
        IUnclonableCredential.Capability memory grief = _capFor(SALT_A, 0, otherAction);
        vm.prank(EXECUTOR);
        vm.expectRevert(
            abi.encodeWithSelector(IUnclonableCredential.CommitmentNotIssued.selector, grief.capabilityCommitment)
        );
        guard.execute(grief, _proof("coupled_idx0"), address(other), RUN_CALLDATA);

        assertFalse(guard.isConsumed(honest.nullifier), "nothing was burned by the failed grief");
        vm.prank(EXECUTOR);
        guard.execute(honest, _proof("coupled_idx0"), TARGET, RUN_CALLDATA);
        assertEq(_runs(), 1, "authorized action still runs");
    }

    /// Consumption cannot be separated from execution: a burned nullifier always means the action ran.
    function test_Coupled_BurnAlwaysExecutes() public {
        IUnclonableCredential.Capability memory cap = _capFor(SALT_A, 0, _runAction());
        _issue(cap);
        vm.prank(EXECUTOR);
        guard.execute(cap, _proof("coupled_idx0"), TARGET, RUN_CALLDATA);
        assertTrue(guard.isConsumed(cap.nullifier), "nullifier burned");
        assertEq(_runs(), 1, "and the action executed in the same call");
    }

    /// Premature spend survives, but coupling changes what it costs. A clone triggering the
    /// authorized action early means the task is done once, not burned away undone.
    function test_Coupled_PrematureBecomesDoneNotDead() public {
        IUnclonableCredential.Capability memory cap = _capFor(SALT_A, 0, _runAction());
        _issue(cap);

        vm.prank(EXECUTOR);
        guard.execute(cap, _proof("coupled_idx0"), TARGET, RUN_CALLDATA);
        assertEq(_runs(), 1, "authorized action executed exactly once");

        vm.prank(EXECUTOR);
        vm.expectRevert(abi.encodeWithSelector(IUnclonableCredential.CredentialAlreadySpent.selector, cap.nullifier));
        guard.execute(cap, _proof("coupled_idx0"), TARGET, RUN_CALLDATA);
        assertEq(_runs(), 1, "still exactly once, done not dead");
    }

    /// A revert cannot emit, so observability is the burn event on the accepting path plus the
    /// named error on the rejecting one. `highestIssuedIndex` is what turns that error into a
    /// diagnosis: a collision at an index the orchestrator never issued is a clone, one at an index
    /// it did issue is its own reissue bug. Without it both look identical to an operator.
    function test_Coupled_CollisionIsClassifiable() public {
        IUnclonableCredential.Capability memory cap = _capFor(SALT_A, 0, _runAction());
        _issue(cap);

        vm.expectEmit(true, true, true, true, address(guard));
        emit IUnclonableCredential.NullifierBurned(cap.nullifier, cap.agentId, cap.capabilityIndex, cap.actionCommitment);
        vm.prank(EXECUTOR);
        guard.execute(cap, _proof("coupled_idx0"), TARGET, RUN_CALLDATA);

        // The collision lands on index 0, which the orchestrator did issue, so this is a reissue
        // bug on its own side rather than evidence of a clone.
        assertEq(guard.highestIssuedIndex(cap.agentId, cap.homeDomainId), 0);
        vm.prank(EXECUTOR);
        vm.expectRevert(abi.encodeWithSelector(IUnclonableCredential.CredentialAlreadySpent.selector, cap.nullifier));
        guard.execute(cap, _proof("coupled_idx0"), TARGET, RUN_CALLDATA);

        // An index beyond the highest issued cannot even reach the spent check, because the
        // commitment was never issued. That is the clone signature.
        IUnclonableCredential.Capability memory unissued = _capFor(SALT_C, 7, _runAction());
        assertGt(unissued.capabilityIndex, guard.highestIssuedIndex(unissued.agentId, unissued.homeDomainId));
        vm.prank(EXECUTOR);
        vm.expectRevert(
            abi.encodeWithSelector(IUnclonableCredential.CommitmentNotIssued.selector, unissued.capabilityCommitment)
        );
        guard.execute(unissued, _proof("coupled_idx0"), TARGET, RUN_CALLDATA);
    }

    /// Recovery is the next index. A burned index stays burned; reauthorize at index + 1.
    function test_Coupled_Recovery_NextIndex() public {
        IUnclonableCredential.Capability memory first = _capFor(SALT_A, 0, _runAction());
        _issue(first);
        vm.prank(EXECUTOR);
        guard.execute(first, _proof("coupled_idx0"), TARGET, RUN_CALLDATA);

        IUnclonableCredential.Capability memory second = _capFor(SALT_B, 1, _runAction());
        _issue(second);
        vm.prank(EXECUTOR);
        guard.execute(second, _proof("coupled_idx1"), TARGET, RUN_CALLDATA);
        assertEq(_runs(), 2, "recovered at the next index, never the burned one");
    }

    /// The nullifier is a constrained public input, not free calldata. The real proof for the honest
    /// capability must be rejected when the caller substitutes a different nullifier.
    function test_Coupled_ForgedNullifier_Reverts() public {
        IUnclonableCredential.Capability memory cap = _capFor(SALT_A, 0, _runAction());
        _issue(cap);

        IUnclonableCredential.Capability memory forged = cap;
        forged.nullifier = bytes32(uint256(cap.nullifier) ^ 1);

        vm.prank(EXECUTOR);
        vm.expectRevert(CoupledCredentialGuard.BadProof.selector);
        guard.execute(forged, _proof("coupled_idx0"), TARGET, RUN_CALLDATA);
        assertEq(_runs(), 0, "a rejected proof runs nothing");
    }

    /// The executor is folded into the commitment preimage and is a constrained public input. The
    /// real proof for the issued executor must be rejected when a clone self-asserts another one.
    function test_Coupled_ForgedExecutor_Reverts() public {
        IUnclonableCredential.Capability memory cap = _capFor(SALT_A, 0, _runAction());
        _issue(cap);

        address otherExecutor = address(0xC0FFEE);
        IUnclonableCredential.Capability memory forged = cap;
        forged.executor = otherExecutor;

        vm.prank(otherExecutor); // passes the msg.sender == cap.executor check
        vm.expectRevert(CoupledCredentialGuard.BadProof.selector);
        guard.execute(forged, _proof("coupled_idx0"), TARGET, RUN_CALLDATA);
        assertEq(_runs(), 0, "a rejected proof runs nothing");
    }

    /// The expiry is folded into the commitment preimage and is a constrained public input. A clone
    /// cannot self-assert a longer expiry against the real proof for the issued one.
    function test_Coupled_ForgedExpiry_Reverts() public {
        IUnclonableCredential.Capability memory cap = _capFor(SALT_A, 0, _runAction());
        _issue(cap);

        IUnclonableCredential.Capability memory forged = cap;
        forged.expiry = cap.expiry + 365 days; // still > block.timestamp, passes the Expired check

        vm.prank(EXECUTOR);
        vm.expectRevert(CoupledCredentialGuard.BadProof.selector);
        guard.execute(forged, _proof("coupled_idx0"), TARGET, RUN_CALLDATA);
        assertEq(_runs(), 0, "a rejected proof runs nothing");
    }

    /// highestIssuedIndex is scoped per (agentId, homeDomainId). Domain A issuing 1..10 must not make
    /// an unissued index 4 in domain B look like a reissue bug instead of a clone.
    function test_CollisionInASecondDomainIsMisclassified() public {
        uint256 domainB = 2;
        domainRegistry.registerDomain(domainB, ORCHESTRATOR);

        for (uint256 i = 1; i <= 10; i++) {
            _issue(_capFor(bytes32(uint256(100 + i)), i, _runAction()));
        }
        assertEq(guard.highestIssuedIndex(AGENT_ID, HOME_DOMAIN_ID), 10);
        assertEq(guard.highestIssuedIndex(AGENT_ID, domainB), 0, "domain B has issued nothing");

        IUnclonableCredential.Capability memory collision = _capFor(domainB, SALT_D, 4, _runAction());
        assertGt(collision.capabilityIndex, guard.highestIssuedIndex(collision.agentId, domainB));

        vm.prank(EXECUTOR);
        vm.expectRevert(
            abi.encodeWithSelector(IUnclonableCredential.CommitmentNotIssued.selector, collision.capabilityCommitment)
        );
        guard.execute(collision, _proof("coupled_idx0"), TARGET, RUN_CALLDATA);
    }
}
