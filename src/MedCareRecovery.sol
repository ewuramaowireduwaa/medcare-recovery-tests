// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// MedCareRecovery - Recovery contract (Proposed recovery layer, Part 2).
/// Part of the recovery layer introduced by this work; not present in the
/// BlockMedCare base system. Authenticates a recovery request by verifying it
/// was signed by the key currently bound to the patient's identity (proof from
/// the seed-recovered key), blocks replay via per-identity nonces, and logs
/// every recovery on-chain for auditability.
contract MedCareRecovery {
    // The key currently authorized for each patient identity.
    mapping(address => address) public activeKey;
    // Whether an identity has been registered.
    mapping(address => bool) public registered;
    // Replay protection: which nonces an identity has already used.
    mapping(address => mapping(uint256 => bool)) public usedNonce;

    event PatientRegistered(address indexed identity, address activeKey);
    event RecoveryPerformed(address indexed identity, address oldKey, address newKey, uint256 nonce);

    /// Register a patient. The seed-derived address is both the identity
    /// and the initial active key.
    function register(address identity) public {
        require(!registered[identity], "Already registered");
        registered[identity] = true;
        activeKey[identity] = identity;
        emit PatientRegistered(identity, identity);
    }

    /// Recover/rotate: bind `newKey` to `identity`, but only if `signature`
    /// over (identity, newKey, nonce) was produced by the CURRENT active key.
    function recover(
        address identity,
        address newKey,
        uint256 nonce,
        bytes memory signature
    ) public {
        require(registered[identity], "Unknown identity");
        require(!usedNonce[identity][nonce], "Replay: nonce used");

        // Rebuild the exact digest the patient signed.
        bytes32 digest = keccak256(abi.encodePacked(identity, newKey, nonce));
        // Apply the standard Ethereum signed-message prefix (EIP-191).
        bytes32 ethHash = keccak256(
            abi.encodePacked("\x19Ethereum Signed Message:\n32", digest)
        );

        address signer = _recover(ethHash, signature);
        require(signer == activeKey[identity], "Bad signature: not the patient");

        address oldKey = activeKey[identity];
        usedNonce[identity][nonce] = true;
        activeKey[identity] = newKey;
        emit RecoveryPerformed(identity, oldKey, newKey, nonce);
    }

    /// Split a 65-byte signature and run ecrecover.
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
