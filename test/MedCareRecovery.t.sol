// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {MedCareRecovery} from "../src/MedCareRecovery.sol";

/// Security tests for MedCareRecovery, mapped to the threat model in the paper.
/// Run: forge install foundry-rs/forge-std && forge test -vv   (500 fuzz runs, see foundry.toml)
contract MedCareRecoveryTest is Test {
    MedCareRecovery rec;

    // Test-only keys.
    uint256 constant IDENTITY_PK = 0xA11CE;   // live identity key (what a device thief holds)
    uint256 constant RECOVERY_PK = 0xBEC0;    // dedicated recovery key (seed-derived, never on the device)
    uint256 constant ATTACKER_PK = 0xB0B;

    address patient;
    address recoveryAddr;

    event RecoveryPerformed(address indexed identity, address oldKey, address newKey, uint256 nonce);

    function setUp() public {
        rec = new MedCareRecovery();
        patient = vm.addr(IDENTITY_PK);
        recoveryAddr = vm.addr(RECOVERY_PK);
        vm.prank(patient);                    // self-registration: msg.sender is the identity
        rec.register(recoveryAddr);
    }

    function _digest(address identity, address newKey, uint256 nonce) internal pure returns (bytes32) {
        bytes32 inner = keccak256(abi.encodePacked(identity, newKey, nonce));
        return keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", inner));
    }

    function _sign(uint256 pk, bytes32 ethHash) internal pure returns (bytes memory sig) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, ethHash);
        sig = abi.encodePacked(r, s, v);
    }

    // ---- Baseline: a request signed by the recovery key succeeds -------------
    function test_ValidRecoverySucceeds() public {
        address newKey = address(0xBEEF);
        bytes memory sig = _sign(RECOVERY_PK, _digest(patient, newKey, 1));
        vm.expectEmit(true, false, false, true);
        emit RecoveryPerformed(patient, patient, newKey, 1);
        rec.recover(patient, newKey, 1, sig);
        assertEq(rec.activeKey(patient), newKey);
    }

    // ---- Threat: account takeover by a device thief ---------------------------
    // The thief holds the LIVE identity key. For any newKey/nonce, a request
    // signed with that key must always revert.
    function testFuzz_DeviceThiefAlwaysRejected(address newKey, uint256 nonce) public {
        vm.assume(newKey != address(0));
        bytes memory sig = _sign(IDENTITY_PK, _digest(patient, newKey, nonce));
        vm.expectRevert(bytes("Bad signature: not the recovery key"));
        rec.recover(patient, newKey, nonce, sig);
    }

    // ---- Threat: unauthorised recovery by any other signer --------------------
    function testFuzz_UnauthorisedSignerAlwaysRejected(address newKey, uint256 nonce) public {
        vm.assume(newKey != address(0));
        bytes memory sig = _sign(ATTACKER_PK, _digest(patient, newKey, nonce));
        vm.expectRevert(bytes("Bad signature: not the recovery key"));
        rec.recover(patient, newKey, nonce, sig);
    }

    // ---- Threat: replay --------------------------------------------------------
    function test_ReplayOfAcceptedRequestReverts() public {
        address newKey = address(0xBEEF);
        bytes memory sig = _sign(RECOVERY_PK, _digest(patient, newKey, 7));
        rec.recover(patient, newKey, 7, sig);
        vm.expectRevert(bytes("Replay: nonce used"));
        rec.recover(patient, newKey, 7, sig);
    }

    function testFuzz_ReplayAlwaysRejected(uint256 nonce, address newKey) public {
        vm.assume(newKey != address(0));
        rec.recover(patient, newKey, nonce, _sign(RECOVERY_PK, _digest(patient, newKey, nonce)));
        address another = address(uint160(uint256(keccak256(abi.encode(newKey, nonce)))));
        vm.assume(another != address(0));
        bytes memory sig2 = _sign(RECOVERY_PK, _digest(patient, another, nonce));
        vm.expectRevert(bytes("Replay: nonce used"));
        rec.recover(patient, another, nonce, sig2);
    }

    // ---- Threat: registration front-running -------------------------------------
    // An attacker registering cannot choose a recovery key for the victim: the
    // contract registers msg.sender only.
    function test_RegistrationBindsOnlyCaller() public {
        address victim = address(0xFEED);
        address attacker = vm.addr(ATTACKER_PK);
        vm.prank(attacker);
        rec.register(recoveryAddr);
        assertEq(rec.recoveryKeyOf(victim), address(0));
        assertFalse(rec.registered(victim));
    }

    // ---- Malformed / unknown calls -------------------------------------------------
    function test_UnregisteredIdentityRejected() public {
        address ghost = address(0xC0FFEE);
        bytes memory sig = _sign(RECOVERY_PK, _digest(ghost, address(0xBEEF), 1));
        vm.expectRevert(bytes("Unknown identity"));
        rec.recover(ghost, address(0xBEEF), 1, sig);
    }

    function test_ZeroNewKeyRejected() public {
        bytes memory sig = _sign(RECOVERY_PK, _digest(patient, address(0), 1));
        vm.expectRevert(bytes("New key is zero"));
        rec.recover(patient, address(0), 1, sig);
    }

    function test_RecoveryKeyMustDifferFromIdentity() public {
        address other = address(0xD00D);
        vm.prank(other);
        vm.expectRevert(bytes("Recovery key must differ from identity"));
        rec.register(other);
    }

    function test_DoubleRegistrationRejected() public {
        vm.prank(patient);
        vm.expectRevert(bytes("Already registered"));
        rec.register(recoveryAddr);
    }

    function testFuzz_MalformedSignatureLengthRejected(bytes memory junk) public {
        vm.assume(junk.length != 65);
        vm.expectRevert(bytes("Bad signature length"));
        rec.recover(patient, address(0xBEEF), 1, junk);
    }
}
