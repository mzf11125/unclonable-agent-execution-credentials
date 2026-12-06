# Formal verification of CoupledCredentialGuard

This folder holds a halmos proof harness for `CoupledCredentialGuard`. Nothing here is deployed by `src/`, and the shipped tree never imports it. The forge test library is not used, so the cheatcode interfaces are declared locally.

## How to run

- Tool: halmos 0.3.3 (symbolic bounded execution).
- Build first with `forge build --ast`, because halmos reads the AST from the build artifacts.
- Run one property at a time: `halmos --contract GuardInvariants --function <check name>`.
- Logs for each run are in `logs/`.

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

- P3 was split into P3a and P3b. The original P3 (target is the recording contract, which has code) also passes on a clean build. Its log is `logs/check_burnImpliesCall_original_clean.log`.
- Earlier, P3 showed a FAIL. That run used stale build artifacts left by a removed debug harness (`DebugP3`), so it was not a result for this harness. It did not reproduce on a clean build, and the debug logs are kept outside this folder.
- Reachability sanity checks (`check_sanity_*`) exist in the file. They are not in the table and were not run in this pass.
- A PASS means halmos found no counterexample within its bounds. No check timed out or errored in this run.

## What is NOT proved

- Circuit soundness. Nothing here shows that the ZK circuit only produces proofs for honest capability openings.
- Verifier correctness. The verifier is modelled as an arbitrary boolean, so the real verifier's behaviour is outside the proof.
- Properties of the domain registry beyond the orchestrator lookup used by P5.
- Cross chain behaviour, gas limits, and liveness.
- Any path not reached within halmos's symbolic bounds.
