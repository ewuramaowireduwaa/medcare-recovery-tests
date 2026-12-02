// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// MedCareRecovery - recovery contract of the proposed recovery layer.
/// Not part of the BlockMedCare base system.
///
/// At registration the identity commits the address of a dedicated RECOVERY KEY
/// (derived from the patient's seed on its own hardened HD path, never held on
/// the everyday device). Re-binding the identity to a new key is accepted only
/// if the request is signed by that recovery key. A thief holding only the live
/// identity key therefore cannot re-bind the identity.
contract MedCareRecovery {
    // The key currently authorised for each patient identity.
    mapping(address => address) public activeKey;
    // The committed recovery-key address for each identity.
    mapping(address => address) public recoveryKey;
    // Whether an identity has been registered.
    mapping(address => bool) public registered;
    // Replay protection: nonces an identity has already used.
    mapping(address => mapping(uint256 => bool)) public usedNonce;

    event PatientRegistered(address indexed identity, address activeKey, address recoveryKey);
    event RecoveryPerformed(address indexed identity, address oldKey, address newKey, uint256 nonce);

    /// Self-registration: the caller is the identity and commits its recovery
    /// key address. Because msg.sender is the identity, nobody can register
    /// (front-run) a recovery key on a victim's behalf.
    function register(address recoveryAddress) public {
        require(recoveryAddress != address(0), "Zero recovery key");
        require(!registered[msg.sender], "Already registered");
        registered[msg.sender] = true;
        activeKey[msg.sender] = msg.sender;
        recoveryKey[msg.sender] = recoveryAddress;
        emit PatientRegistered(msg.sender, msg.sender, recoveryAddress);
    }

    /// Re-bind `newKey` to `identity`, only if `signature` over
    /// (identity, newKey, nonce) was produced by the committed recovery key.
    /// Anyone may submit the transaction; authority comes from the signature.
    function recover(
        address identity,
        address newKey,
        uint256 nonce,
        bytes memory signature
    ) public {
        require(registered[identity], "Unknown identity");
        require(newKey != address(0), "Zero new key");
        require(!usedNonce[identity][nonce], "Replay: nonce used");

        bytes32 digest = keccak256(abi.encodePacked(identity, newKey, nonce));
        bytes32 ethHash = keccak256(
            abi.encodePacked("\x19Ethereum Signed Message:\n32", digest)
        );

        address signer = _recover(ethHash, signature);
        require(signer != address(0) && signer == recoveryKey[identity],
            "Bad signature: not the recovery key");

        address oldKey = activeKey[identity];
        usedNonce[identity][nonce] = true;
        activeKey[identity] = newKey;
        emit RecoveryPerformed(identity, oldKey, newKey, nonce);
    }

    function _recover(bytes32 hash, bytes memory sig) internal pure returns (address) {
        require(sig.length == 65, "Bad signature length");
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
            v := byte(0, mload(add(sig, 96)))
        }
        if (v < 27) {
            v += 27;
        }
        return ecrecover(hash, v, r, s);
    }
}
