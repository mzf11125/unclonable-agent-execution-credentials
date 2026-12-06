# Formal verification of CoupledCredentialGuard

This folder holds a halmos proof harness for `CoupledCredentialGuard`. Nothing here is deployed by `src/`, and the shipped tree never imports it. The forge test library is not used, so the cheatcode interfaces are declared locally.

## How to run

- Tool: halmos 0.3.3 (symbolic bounded execution).
- Build first with `forge build --ast`, because halmos reads the AST from the build artifacts.
- Run one property at a time: `halmos --contract GuardInvariants --function <check name>`.
- Rerun every check in turn with `for f in $(grep -o 'function check_[A-Za-z0-9_]*' test/formal/GuardInvariants.t.sol | awk '{print $2}'); do halmos --function $f; done`. Expect PASS for P1 to P6 and FAIL for the three `check_sanity_*` checks.

## Verifier assumption

`SymbolicVerifier.verify` returns an unconstrained boolean. Every property is therefore proven for every possible verifier outcome, including a verifier that accepts proofs it should reject. The results say nothing about whether the real verifier accepts only valid proofs.

## No code target note

A call to an address with no code succeeds and runs nothing. `execute` burns the nullifier before the call, so a codeless target burns the capability with no action taking place. This is the documented behaviour of the guard and not a defect in the harness. `check_noCodeTargetStillBurns` (P3b) records it. `check_burnImpliesCallWhenTargetHasCode` (P3a) covers the case where the target has code.

## Results

| ID | Check | Property | Status |
|----|-------|----------|--------|
| P1 | `check_consumedNeverUnconsumes` | `consumed[n]` never changes from true to false through `issue` or `execute` | PASS |
| P2 | `check_noDoubleSpend` | After one successful `execute` for a nullifier, a second `execute` with the same nullifier reverts | PASS |
| P3a | `check_burnImpliesCallWhenTargetHasCode` | Target has code. A successful `execute` calls the recording target exactly once and sets `consumed` | PASS |
| P3b | `check_noCodeTargetStillBurns` | Codeless target. A successful `execute` still sets `consumed`, and nothing runs | PASS |
| P4 | `check_requiresIssuance` | `execute` never succeeds for a commitment that was not issued | PASS |
| P5 | `check_onlyDomainOrchestratorIssues` | `issue` succeeds only when the caller is the registered orchestrator of the domain | PASS |
| P6 | `check_failedActionLeavesNoBurn` | If the target call reverts with `ActionReverted`, `consumed` is unchanged | PASS |

Notes on the table:

- Reachability sanity checks (`check_sanity_*`) assert the opposite of a property. Each one is expected to FAIL, because a counterexample shows that the success or revert path the proofs depend on can be reached. All three failed as expected on a fresh run (`check_sanity_executeCanSucceed`, `check_sanity_issueCanSucceed`, `check_sanity_actionRevertReachable`), so the PASS rows above are not vacuous.
- Mutation check, run once by hand and not kept in the tree. Removing the line that sets `consumed[cap.nullifier]` made P2 and P3a fail. Removing the issuance check made P4 fail.
- A PASS means halmos found no counterexample within its bounds. No check timed out or errored in the fresh run.

## What is NOT proved

- Circuit soundness. Nothing here shows that the ZK circuit only produces proofs for honest capability openings.
- Verifier correctness. The verifier is modelled as an arbitrary boolean, so the real verifier's behaviour is outside the proof.
- Properties of the domain registry beyond the orchestrator lookup used by P5.
- Cross chain behaviour, gas limits, and liveness.
- Any path not reached within halmos's symbolic bounds.
