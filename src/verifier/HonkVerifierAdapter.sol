// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.0;

import {IVerifier} from "./IVerifier.sol";
import {IUnclonableCredential} from "../interfaces/IUnclonableCredential.sol";

/// @title HonkVerifierAdapter — Maps Capability to Circuit Public Inputs
/// @notice Wraps the bb-generated HonkVerifier and builds the public input
///         array from an IUnclonableCredential.Capability struct.
contract HonkVerifierAdapter is IVerifier {
    /// @notice Gas forwarded to the generated verifier. A valid proof needs about 1.54 million.
    /// @dev Some malformed proofs make the generated verifier burn up to billions of gas before it
    ///      rejects. Capping the forwarded gas turns those into a false result with bounded cost.
    uint256 public constant VERIFIER_GAS_CAP = 6_000_000;

    IVerifier public immutable verifier;

    constructor(address _verifier) {
        verifier = IVerifier(_verifier);
    }

    /// @notice Build the 9 public inputs expected by the Noir circuit
    /// @dev Order: [capabilityCommitment, agentId, homeChainId, homeDomainId,
    ///         capabilityIndex, actionCommitment, executor, expiry, nullifier]
    function _buildPublicInputs(
        IUnclonableCredential.Capability calldata cap
    ) internal pure returns (bytes32[] memory) {
        bytes32[] memory inputs = new bytes32[](9);
        inputs[0] = cap.capabilityCommitment;
        inputs[1] = bytes32(uint256(cap.agentId));
        inputs[2] = bytes32(uint256(cap.homeChainId));
        inputs[3] = bytes32(uint256(cap.homeDomainId));
        inputs[4] = bytes32(uint256(cap.capabilityIndex));
        inputs[5] = cap.actionCommitment;
        inputs[6] = bytes32(uint256(uint160(cap.executor)));
        inputs[7] = bytes32(uint256(cap.expiry));
        inputs[8] = cap.nullifier;
        return inputs;
    }

    /// @notice Verify a proof against a Capability.
    function verify(
        bytes calldata proof,
        IUnclonableCredential.Capability calldata cap
    ) external view returns (bool) {
        bytes32[] memory publicInputs = _buildPublicInputs(cap);
        return _verifyRaw(proof, publicInputs);
    }

    /// @notice Verify a proof against raw public inputs.
    /// @dev The generated HonkVerifier reverts on an invalid proof, while IVerifier reports
    ///      validity as a bool. Map a revert to false so callers see a rejection, not a revert.
    function verify(
        bytes calldata proof,
        bytes32[] calldata publicInputs
    ) external view returns (bool) {
        return _verifyRaw(proof, publicInputs);
    }

    function _verifyRaw(bytes calldata proof, bytes32[] memory publicInputs) internal view returns (bool) {
        try verifier.verify{gas: VERIFIER_GAS_CAP}(proof, publicInputs) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }
}
