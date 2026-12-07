// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.0;

// Halmos proof harness for CoupledCredentialGuard. Lives only under test/formal.
// Nothing here is deployed by src/ and the shipped tree never imports it.
// forge-std is deliberately not used, so the cheatcode interfaces are declared locally.

import {IUnclonableCredential} from "../../src/interfaces/IUnclonableCredential.sol";
import {CoupledCredentialGuard} from "../../src/CoupledCredentialGuard.sol";
import {DomainRegistry} from "../../src/libraries/DomainRegistry.sol";
import {CapabilityCommitment} from "../../src/libraries/CapabilityCommitment.sol";
import {IVerifier} from "../../src/verifier/IVerifier.sol";

/// @dev Halmos symbolic cheatcodes (address keccak256("svm cheat code")).
interface ISVM {
    function createBool(string calldata name) external pure returns (bool);
    function createUint256(string calldata name) external pure returns (uint256);
    function createBytes32(string calldata name) external pure returns (bytes32);
    function createAddress(string calldata name) external pure returns (address);
    function createBytes(uint256 length, string calldata name) external pure returns (bytes memory);
    function enableSymbolicStorage(address target) external;
}

/// @dev Halmos / hevm cheatcodes (address keccak256("hevm cheat code")).
interface IVm {
    function prank(address sender) external;
    function assume(bool condition) external;
    function load(address target, bytes32 slot) external view returns (bytes32);
}

/// @notice Symbolic model of the verifier. Every call returns an unconstrained boolean,
///         so every proof is treated as either valid or invalid by the solver.
contract SymbolicVerifier is IVerifier {
    ISVM internal constant SVM = ISVM(address(uint160(uint256(keccak256("svm cheat code")))));

    function verify(bytes calldata, bytes32[] calldata) external pure override returns (bool) {
        return SVM.createBool("verifier.out");
    }
}

/// @notice Recording target. Counts every call it receives. It has NO other entry point, so no
///         calldata can select a getter that bypasses the counter. The count is read from
///         storage slot 0 via vm.load.
contract RecordingTarget {
    uint256 internal calls;

    fallback() external {
        calls++;
    }
}

/// @notice Target that always reverts. Used for the reachability sanity check on P6.
contract RevertingTarget {
    fallback() external {
        revert();
    }
}

contract GuardInvariants {
    ISVM internal constant SVM = ISVM(address(uint160(uint256(keccak256("svm cheat code")))));
    IVm internal constant VM = IVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    CoupledCredentialGuard internal guard;
    DomainRegistry internal reg;
    SymbolicVerifier internal verifier;
    RecordingTarget internal rec;
    RevertingTarget internal rev;

    function setUp() public {
        verifier = new SymbolicVerifier();
        reg = new DomainRegistry();
        guard = new CoupledCredentialGuard(address(verifier), address(reg));
        rec = new RecordingTarget();
        rev = new RevertingTarget();
        // Arbitrary pre-state: consumed and issued are unconstrained symbols, so every property
        // is proven from any prior state, not only from an empty guard.
        SVM.enableSymbolicStorage(address(guard));
    }

    // ---------------------------------------------------------------- helpers

    /// @dev Symbolic capability. homeChainId is fixed to the chain, and expiry is in the future.
    function _cap(string memory t) internal returns (IUnclonableCredential.Capability memory c) {
        c.nullifier = SVM.createBytes32(string.concat(t, ".nullifier"));
        c.capabilityCommitment = SVM.createBytes32(string.concat(t, ".commit"));
        c.agentId = SVM.createUint256(string.concat(t, ".agent"));
        c.homeChainId = block.chainid;
        c.homeDomainId = SVM.createUint256(string.concat(t, ".domain"));
        c.capabilityIndex = SVM.createUint256(string.concat(t, ".index"));
        c.actionCommitment = SVM.createBytes32(string.concat(t, ".action"));
        c.executor = SVM.createAddress(string.concat(t, ".executor"));
        c.expiry = SVM.createUint256(string.concat(t, ".expiry"));
        VM.assume(c.expiry >= block.timestamp);
    }

    /// @dev Registers domain d with a nonzero symbolic orchestrator and returns that orchestrator.
    function _activeDomain(uint256 d) internal returns (address orch) {
        orch = SVM.createAddress("orchestrator");
        VM.assume(orch != address(0));
        reg.registerDomain(d, orch);
    }

    function _issue(IUnclonableCredential.Capability memory c, address from) internal returns (bool ok) {
        VM.prank(from);
        (ok,) = address(guard).call(
            abi.encodeCall(
                IUnclonableCredential.issue,
                (c.capabilityCommitment, c.agentId, c.homeDomainId, c.capabilityIndex)
            )
        );
    }

    function _exec(
        IUnclonableCredential.Capability memory c,
        bytes memory proof,
        address target,
        bytes memory callData
    ) internal returns (bool ok, bytes memory ret) {
        VM.prank(c.executor);
        (ok, ret) = address(guard).call(
            abi.encodeCall(IUnclonableCredential.execute, (c, proof, target, callData))
        );
    }

    // ------------------------------------------------------------ properties

    /// P1. For any call to issue or execute with symbolic arguments from a symbolic caller,
    ///     consumed[n] never goes from true to false.
    function check_consumedNeverUnconsumes(bytes32 n, bool doIssue, address caller) public {
        VM.assume(caller != address(0));
        bool before = guard.consumed(n);

        if (doIssue) {
            bytes32 c = SVM.createBytes32("p1.commit");
            uint256 agent = SVM.createUint256("p1.agent");
            uint256 d = SVM.createUint256("p1.domain");
            uint256 idx = SVM.createUint256("p1.index");
            VM.prank(caller);
            address(guard).call(
                abi.encodeCall(IUnclonableCredential.issue, (c, agent, d, idx))
            );

        } else {
            IUnclonableCredential.Capability memory cap = _cap("p1");
            cap.nullifier = n;
            cap.executor = caller;
            _activeDomain(cap.homeDomainId);
            VM.prank(caller);
            address(guard).call(
                abi.encodeCall(
                    IUnclonableCredential.execute,
                    (
                        cap,
                        SVM.createBytes(64, "p1.proof"),
                        SVM.createAddress("p1.target"),
                        SVM.createBytes(36, "p1.callData")
                    )
                )
            );

        }

        bool afterwards = guard.consumed(n);
        assert(!before || afterwards);
    }

    /// P2. After one successful execute for nullifier n, any second execute with the same
    ///     nullifier reverts. Proof, target, callData and every other field of the second
    ///     capability are symbolic.
    function check_noDoubleSpend() public {
        IUnclonableCredential.Capability memory c1 = _cap("p2a");
        address orch = _activeDomain(c1.homeDomainId);
        address t1 = SVM.createAddress("p2.target1");
        bytes memory cd1 = SVM.createBytes(36, "p2.callData1");
        c1.actionCommitment = CapabilityCommitment.computeActionCommitment(t1, cd1);
        bool issued1 = _issue(c1, orch);
        VM.assume(issued1);
        (bool ok1,) = _exec(c1, SVM.createBytes(64, "p2.proof1"), t1, cd1);
        VM.assume(ok1);

        IUnclonableCredential.Capability memory c2 = _cap("p2b");
        c2.nullifier = c1.nullifier;
        (bool ok2,) = _exec(
            c2,
            SVM.createBytes(64, "p2.proof2"),
            SVM.createAddress("p2.target2"),
            SVM.createBytes(36, "p2.callData2")
        );
        assert(!ok2);
    }

    /// P3a. Target has code (the recording target). If execute returns without reverting, the
    ///      recording target was called exactly once and consumed[cap.nullifier] is true.
    function check_burnImpliesCallWhenTargetHasCode() public {
        VM.assume(address(rec).code.length > 0);
        IUnclonableCredential.Capability memory c = _cap("p3a");
        address orch = _activeDomain(c.homeDomainId);
        bytes memory cd = SVM.createBytes(36, "p3a.callData");
        c.actionCommitment = CapabilityCommitment.computeActionCommitment(address(rec), cd);
        VM.assume(_issue(c, orch));
        (bool ok,) = _exec(c, SVM.createBytes(64, "p3a.proof"), address(rec), cd);
        if (ok) {
            assert(uint256(VM.load(address(rec), bytes32(uint256(0)))) == 1);
            assert(guard.consumed(c.nullifier));
        }
    }

    /// P3b. Documents the no code case. The target is a codeless address, so the low level call
    ///      succeeds without running any code. execute still burns the nullifier, so a success
    ///      with a codeless target is a burn with no action. This is the spec, not a bug.
    function check_noCodeTargetStillBurns() public {
        address noCode = address(uint160(0xBEEF));
        VM.assume(noCode.code.length == 0);
        IUnclonableCredential.Capability memory c = _cap("p3b");
        address orch = _activeDomain(c.homeDomainId);
        bytes memory cd = SVM.createBytes(36, "p3b.callData");
        c.actionCommitment = CapabilityCommitment.computeActionCommitment(noCode, cd);
        VM.assume(_issue(c, orch));
        (bool ok,) = _exec(c, SVM.createBytes(64, "p3b.proof"), noCode, cd);
        if (ok) {
            assert(guard.consumed(c.nullifier));
        }
    }

    /// P4. execute never succeeds for a capabilityCommitment that was not issued. The action
    ///     commitment is set to match the call, so issuance is the only remaining gate.
    function check_requiresIssuance() public {
        IUnclonableCredential.Capability memory c = _cap("p4");
        _activeDomain(c.homeDomainId);
        address t = SVM.createAddress("p4.target");
        bytes memory cd = SVM.createBytes(36, "p4.callData");
        c.actionCommitment = CapabilityCommitment.computeActionCommitment(t, cd);
        VM.assume(!guard.issued(c.capabilityCommitment));
        (bool ok,) = _exec(c, SVM.createBytes(64, "p4.proof"), t, cd);
        assert(!ok);
    }

    /// P5. issue succeeds only when msg.sender equals the orchestrator the registry records for
    ///     homeDomainId. The domain may be registered or unregistered. The caller is assumed
    ///     nonzero, since no EOA has address zero.
    function check_onlyDomainOrchestratorIssues() public {
        uint256 d = SVM.createUint256("p5.domain");
        address caller = SVM.createAddress("p5.caller");
        VM.assume(caller != address(0));
        if (SVM.createBool("p5.registered")) {
            address o = SVM.createAddress("p5.orchestrator");
            VM.assume(o != address(0));
            reg.registerDomain(d, o);
        }
        bytes32 c = SVM.createBytes32("p5.commit");
        uint256 agent = SVM.createUint256("p5.agent");
        uint256 idx = SVM.createUint256("p5.index");
        VM.prank(caller);
        (bool ok,) = address(guard).call(abi.encodeCall(IUnclonableCredential.issue, (c, agent, d, idx)));
        assert(!ok || caller == reg.orchestratorOf(d));
    }

    /// P6. If the target call reverts (ActionReverted), consumed[n] is unchanged.
    ///     The target is symbolic, so the solver may alias it to any deployed contract, including
    ///     the registry, which reverts on unknown selectors.
    function check_failedActionLeavesNoBurn() public {
        IUnclonableCredential.Capability memory c = _cap("p6");
        address orch = _activeDomain(c.homeDomainId);
        address t = SVM.createAddress("p6.target");
        bytes memory cd = SVM.createBytes(36, "p6.callData");
        c.actionCommitment = CapabilityCommitment.computeActionCommitment(t, cd);
        VM.assume(_issue(c, orch));
        bool before = guard.consumed(c.nullifier);
        (bool ok, bytes memory ret) = _exec(c, SVM.createBytes(64, "p6.proof"), t, cd);
        if (!ok && bytes4(ret) == CoupledCredentialGuard.ActionReverted.selector) {
            assert(guard.consumed(c.nullifier) == before);
        }
    }

    // ------------------------------------------------- reachability sanity checks
    // These assert the opposite of a property. A counterexample is EXPECTED. It shows the
    // success or revert path the property depends on is reachable, so the proofs above are not
    // vacuous. A PASS here would mean the harness can never reach that path.

    /// S1. Expect FAIL: a successful execute with an issued commitment is reachable.
    function check_sanity_executeCanSucceed() public {
        IUnclonableCredential.Capability memory c = _cap("s1");
        address orch = _activeDomain(c.homeDomainId);
        address t = SVM.createAddress("s1.target");
        bytes memory cd = SVM.createBytes(36, "s1.callData");
        c.actionCommitment = CapabilityCommitment.computeActionCommitment(t, cd);
        VM.assume(_issue(c, orch));
        (bool ok,) = _exec(c, SVM.createBytes(64, "s1.proof"), t, cd);
        assert(!ok);
    }

    /// S2. Expect FAIL: the orchestrator can issue.
    function check_sanity_issueCanSucceed() public {
        uint256 d = SVM.createUint256("s2.domain");
        address o = SVM.createAddress("s2.orchestrator");
        VM.assume(o != address(0));
        reg.registerDomain(d, o);
        VM.prank(o);
        (bool ok,) = address(guard).call(
            abi.encodeCall(
                IUnclonableCredential.issue,
                (SVM.createBytes32("s2.commit"), SVM.createUint256("s2.agent"), d, SVM.createUint256("s2.index"))
            )
        );
        assert(!ok);
    }

    /// S3. Expect FAIL: a target call that reverts is reachable, so the ActionReverted branch
    ///     in P6 is exercised. Uses the concrete reverting target.
    function check_sanity_actionRevertReachable() public {
        IUnclonableCredential.Capability memory c = _cap("s3");
        address orch = _activeDomain(c.homeDomainId);
        bytes memory cd = SVM.createBytes(36, "s3.callData");
        c.actionCommitment = CapabilityCommitment.computeActionCommitment(address(rev), cd);
        VM.assume(_issue(c, orch));
        (bool ok, bytes memory ret) = _exec(c, SVM.createBytes(64, "s3.proof"), address(rev), cd);
        assert(ok || bytes4(ret) != CoupledCredentialGuard.ActionReverted.selector);
    }
}
