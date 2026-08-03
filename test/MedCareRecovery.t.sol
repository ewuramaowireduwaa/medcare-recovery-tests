// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {MedCareRecovery} from "../src/MedCareRecovery.sol";

/// Empirical security tests for MedCareRecovery, mapped to the threats in
/// the paper's threat model (Section 3.2) and Table tab:tests.
contract MedCareRecoveryTest is Test {
    MedCareRecovery rec;

    // Simple, unambiguous test-only private keys (Foundry's standard
    // Alice/Bob convention) -- avoids transcription errors from long hex.
    uint256 constant PATIENT_PK  = 0xA11CE;
    uint256 constant ATTACKER_PK = 0xB0B;

    address patient;
    address attacker;

    event RecoveryPerformed(address indexed identity, address oldKey, address newKey, uint256 nonce);

    function setUp() public {
        rec = new MedCareRecovery();
        patient  = vm.addr(PATIENT_PK);
        attacker = vm.addr(ATTACKER_PK);
        rec.register(patient); // identity == initial active key, per the contract
    }

    /// Build the exact EIP-191 digest the contract reconstructs internally.
    function _digest(address identity, address newKey, uint256 nonce) internal pure returns (bytes32) {
        bytes32 inner = keccak256(abi.encodePacked(identity, newKey, nonce));
        return keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", inner));
    }

    function _sign(uint256 pk, bytes32 ethHash) internal pure returns (bytes memory sig) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, ethHash);
        sig = abi.encodePacked(r, s, v);
    }

    // ---- Threat: account takeover on recovery -----------------------------
    // Property (fuzz) test: for ANY newKey/nonce chosen by an attacker who
    // signs with a key that is NOT the currently bound key, the request
    // must always revert. This is the reviewer-requested fuzz test.
    function testFuzz_AccountTakeoverAlwaysRejected(address newKey, uint256 nonce) public {
        bytes32 ethHash = _digest(patient, newKey, nonce);
        bytes memory badSig = _sign(ATTACKER_PK, ethHash); // signed by attacker, not patient
        vm.expectRevert(bytes("Bad signature: not the patient"));
        rec.recover(patient, newKey, nonce, badSig);
    }

    // A correctly-signed request from the true patient key succeeds and
    // rebinds the active key (baseline "does it actually work" check).
    function test_ValidRecoverySucceeds() public {
        address newKey = address(0xBEEF);
        uint256 nonce = 1;
        bytes memory sig = _sign(PATIENT_PK, _digest(patient, newKey, nonce));

        vm.expectEmit(true, false, false, true);
        emit RecoveryPerformed(patient, patient, newKey, nonce);
        rec.recover(patient, newKey, nonce, sig);

        assertEq(rec.activeKey(patient), newKey);
    }

    // ---- Threat: replay of recovery request --------------------------------
    // A valid request accepted once must be rejected if resubmitted verbatim
    // (same nonce), even though the signature itself is perfectly valid.
    function test_ReplayOfAcceptedRequestReverts() public {
        address newKey = address(0xBEEF);
        uint256 nonce = 7;
        bytes memory sig = _sign(PATIENT_PK, _digest(patient, newKey, nonce));

        rec.recover(patient, newKey, nonce, sig);       // first use: accepted

        vm.expectRevert(bytes("Replay: nonce used"));
        rec.recover(patient, newKey, nonce, sig);        // replay: rejected
    }

    // Fuzzed version: whatever nonce is chosen, reusing it must always fail
    // on the second submission, regardless of which valid newKey was used.
    function testFuzz_ReplayAlwaysRejected(uint256 nonce, address newKey) public {
        bytes memory sig = _sign(PATIENT_PK, _digest(patient, newKey, nonce));
        rec.recover(patient, newKey, nonce, sig);

        // Second submission with the SAME nonce (any signature) must revert,
        // even a validly re-signed one for a different target key.
        address anotherKey = address(uint160(uint256(keccak256(abi.encode(newKey, nonce)))));
        bytes memory sig2 = _sign(PATIENT_PK, _digest(patient, anotherKey, nonce));
        vm.expectRevert(bytes("Replay: nonce used"));
        rec.recover(patient, anotherKey, nonce, sig2);
    }

    // ---- Threat: recovery request for an unregistered identity ------------
    function test_UnregisteredIdentityRejected() public {
        address ghost = address(0xC0FFEE);
        bytes memory sig = _sign(PATIENT_PK, _digest(ghost, address(0xBEEF), 1));
        vm.expectRevert(bytes("Unknown identity"));
        rec.recover(ghost, address(0xBEEF), 1, sig);
    }

    // ---- Sanity: double registration is rejected ---------------------------
    function test_DoubleRegistrationRejected() public {
        vm.expectRevert(bytes("Already registered"));
        rec.register(patient);
    }

    // ---- Sanity: malformed signature length is rejected --------------------
    function testFuzz_MalformedSignatureLengthRejected(bytes memory junk) public {
        vm.assume(junk.length != 65);
        vm.expectRevert(bytes("Bad signature length"));
        rec.recover(patient, address(0xBEEF), 1, junk);
    }
}
