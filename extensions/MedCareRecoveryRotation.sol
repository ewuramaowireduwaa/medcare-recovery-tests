// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// PROPOSED EXTENSION - not the contract deployed on Sepolia.
/// Adds (1) recovery-key rotation inside `recover`, (2) a standalone `rotate`,
/// and (3) domain separation (chain id + contract address) in the signed digest.
contract MedCareRecoveryRotation {
    mapping(address => address) public activeKey;
    mapping(address => address) public recoveryKey;
    mapping(address => bool) public registered;
    mapping(address => mapping(uint256 => bool)) public usedNonce;

    event PatientRegistered(address indexed identity, address activeKey, address recoveryKey);
    event RecoveryPerformed(address indexed identity, address oldKey, address newKey, address newRecoveryKey, uint256 nonce);
    event RecoveryKeyRotated(address indexed identity, address newRecoveryKey, uint256 nonce);

    function register(address recoveryAddress) public {
        require(recoveryAddress != address(0), "Zero recovery key");
        require(!registered[msg.sender], "Already registered");
        registered[msg.sender] = true;
        activeKey[msg.sender] = msg.sender;
        recoveryKey[msg.sender] = recoveryAddress;
        emit PatientRegistered(msg.sender, msg.sender, recoveryAddress);
    }

    /// Re-bind the identity AND commit a fresh recovery key in one transaction.
    function recover(
        address identity,
        address newKey,
        address newRecoveryKey,
        uint256 nonce,
        bytes memory signature
    ) public {
        require(registered[identity], "Unknown identity");
        require(newKey != address(0) && newRecoveryKey != address(0), "Zero key");
        require(!usedNonce[identity][nonce], "Replay: nonce used");
        bytes32 digest = keccak256(abi.encodePacked(
            block.chainid, address(this), identity, newKey, newRecoveryKey, nonce));
        require(_signer(digest, signature) == recoveryKey[identity],
            "Bad signature: not the recovery key");
        address oldKey = activeKey[identity];
        usedNonce[identity][nonce] = true;
        activeKey[identity] = newKey;
        recoveryKey[identity] = newRecoveryKey;
        emit RecoveryPerformed(identity, oldKey, newKey, newRecoveryKey, nonce);
    }

    /// Precautionary rotation of the recovery key, signed by the current one.
    function rotate(
        address identity,
        address newRecoveryKey,
        uint256 nonce,
        bytes memory signature
    ) public {
        require(registered[identity], "Unknown identity");
        require(newRecoveryKey != address(0), "Zero key");
        require(!usedNonce[identity][nonce], "Replay: nonce used");
        bytes32 digest = keccak256(abi.encodePacked(
            block.chainid, address(this), identity, newRecoveryKey, nonce));
        require(_signer(digest, signature) == recoveryKey[identity],
            "Bad signature: not the recovery key");
        usedNonce[identity][nonce] = true;
        recoveryKey[identity] = newRecoveryKey;
        emit RecoveryKeyRotated(identity, newRecoveryKey, nonce);
    }

    function _signer(bytes32 digest, bytes memory sig) internal pure returns (address) {
        require(sig.length == 65, "Bad signature length");
        bytes32 ethHash = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));
        bytes32 r; bytes32 s; uint8 v;
        assembly {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
            v := byte(0, mload(add(sig, 96)))
        }
        if (v < 27) { v += 27; }
        address a = ecrecover(ethHash, v, r, s);
        require(a != address(0), "Bad signature: not the recovery key");
        return a;
    }
}
