// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.0;

import {Test} from "forge-std/Test.sol";
import {IVerifier} from "src/verifier/IVerifier.sol";
import {HonkVerifier} from "src/verifier/HonkVerifier.sol";
import {HonkVerifierAdapter} from "src/verifier/HonkVerifierAdapter.sol";

/// @notice Compares the generated Solidity verifier with bb verify on a corpus of mutated proofs.
/// @dev script/gen_proof_mutants.py builds the corpus and records bb's verdict for every entry.
///      This test never decides what a verdict should be. It only checks that the adapter agrees
///      with bb, on both acceptance and rejection. A mutant that bb accepts is recorded as an
///      accepted entry, so the adapter must accept it too.
///      The corpus is checked in batches because one transaction cannot hold every verifier call.
contract VerifierDifferentialTest is Test {
    uint256 internal constant NUM_PUBLIC_INPUTS = 9;
    uint256 internal constant MIN_MUTANTS = 200;
    uint256 internal constant BATCHES = 12;

    IVerifier internal verifier;

    function setUp() public {
        verifier = new HonkVerifierAdapter(address(new HonkVerifier()));
    }

    function test_Batch_00() public { _checkBatch(0); }
    function test_Batch_01() public { _checkBatch(1); }
    function test_Batch_02() public { _checkBatch(2); }
    function test_Batch_03() public { _checkBatch(3); }
    function test_Batch_04() public { _checkBatch(4); }
    function test_Batch_05() public { _checkBatch(5); }
    function test_Batch_06() public { _checkBatch(6); }
    function test_Batch_07() public { _checkBatch(7); }
    function test_Batch_08() public { _checkBatch(8); }
    function test_Batch_09() public { _checkBatch(9); }
    function test_Batch_10() public { _checkBatch(10); }
    function test_Batch_11() public { _checkBatch(11); }

    function _checkBatch(uint256 batch) internal {
        string memory root = vm.projectRoot();
        string memory json = vm.readFile(string.concat(root, "/test/fixtures/mutants/manifest.json"));
        string[] memory ids = vm.parseJsonKeys(json, ".entries");
        require(ids.length >= MIN_MUTANTS + 6, "mutant corpus too small");

        uint256 batchSize = (ids.length + BATCHES - 1) / BATCHES;
        uint256 start = batch * batchSize;
        uint256 end = start + batchSize;
        if (end > ids.length) {
            end = ids.length;
        }
        require(start < end, "empty batch");

        for (uint256 i = start; i < end; i++) {
            string memory entry = string.concat(".entries.", ids[i]);
            string memory proofPath = vm.parseJsonString(json, string.concat(entry, ".proof"));
            string memory inputPath = vm.parseJsonString(json, string.concat(entry, ".public_inputs"));
            bool expected = vm.parseJsonBool(json, string.concat(entry, ".expected"));

            bytes memory proof = vm.readFileBinary(string.concat(root, "/", proofPath));
            bytes memory raw = vm.readFileBinary(string.concat(root, "/", inputPath));
            require(raw.length == NUM_PUBLIC_INPUTS * 32, "wrong public input length");
            bytes32[] memory inputs = new bytes32[](NUM_PUBLIC_INPUTS);
            for (uint256 j = 0; j < NUM_PUBLIC_INPUTS; j++) {
                bytes32 word;
                assembly {
                    word := mload(add(add(raw, 32), mul(j, 32)))
                }
                inputs[j] = word;
            }

            // The adapter caps the gas it forwards, so even the mutants that make the generated
            // verifier run for billions of gas return false at a bounded cost.
            bool actual = _verifyBounded(proof, inputs, ids[i]);
            assertEq(
                actual,
                expected,
                string.concat("verdict mismatch for ", ids[i], " expected ", vm.toString(expected))
            );
        }
    }

    function _verifyBounded(bytes memory proof, bytes32[] memory inputs, string memory id)
        internal
        returns (bool ok)
    {
        uint256 gasBefore = gasleft();
        ok = verifier.verify(proof, inputs);
        assertLt(gasBefore - gasleft(), 7_000_000, string.concat("unbounded gas for ", id));
    }
}
