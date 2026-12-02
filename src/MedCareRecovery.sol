// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// MedCareRecovery - recovery contract of the proposed recovery layer (not part of the
/// BlockMedCare base system). This is the source of the contract deployed on Sepolia at
/// 0xDd430C092e6e3C1e6E4D3595d21ccd6deA430855: compiled with solc 0.8.20 (optimizer off) its
/// runtime bytecode is identical to the deployed one (ignoring the metadata hash).
///
/// The identity commits a dedicated RECOVERY KEY at registration (derived from the seed on its own
/// hardened HD path, never held on the everyday device). Re-binding is accepted only if signed by
/// that recovery key, so a thief with the live identity key cannot re-bind the identity.
contract MedCareRecovery {
    mapping(address => address) public activeKey;
    mapping(address => address) public recoveryKeyOf;
    mapping(address => bool) public registered;
    mapping(address => mapping(uint256 => bool)) public usedNonce;

    event PatientRegistered(address indexed identity, address activeKey, address recoveryKey);
    event RecoveryPerformed(address indexed identity, address oldKey, address newKey, uint256 nonce);

    function register(address recoveryAddress) public {
        address identity = msg.sender;
        require(!registered[identity], "Already registered");
        require(recoveryAddress != address(0), "Recovery key is zero");
        require(recoveryAddress != identity, "Recovery key must differ from identity");
        registered[identity] = true;
        activeKey[identity] = identity;
        recoveryKeyOf[identity] = recoveryAddress;
        emit PatientRegistered(identity, identity, recoveryAddress);
    }

    function recover(address identity, address newKey, uint256 nonce, bytes memory signature) public {
        require(registered[identity], "Unknown identity");
        require(newKey != address(0), "New key is zero");
        require(!usedNonce[identity][nonce], "Replay: nonce used");
        bytes32 digest = keccak256(abi.encodePacked(identity, newKey, nonce));
        bytes32 ethHash = _toEthSigned(digest);
        address signer = _recover(ethHash, signature);
        require(signer == recoveryKeyOf[identity], "Bad signature: not the recovery key");
        address oldKey = activeKey[identity];
        usedNonce[identity][nonce] = true;
        activeKey[identity] = newKey;
        emit RecoveryPerformed(identity, oldKey, newKey, nonce);
    }

    function _toEthSigned(bytes32 digest) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));
    }

    function _recover(bytes32 hash, bytes memory sig) internal pure returns (address) {
        require(sig.length == 65, "Bad signature length");
        bytes32 r; bytes32 s; uint8 v;
        assembly {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
            v := byte(0, mload(add(sig, 96)))
        }
        if (v < 27) { v += 27; }
        require(uint256(s) <= 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0, "Bad signature s-value");
        require(v == 27 || v == 28, "Bad signature v-value");
        address signer = ecrecover(hash, v, r, s);
        require(signer != address(0), "Bad signature: zero address");
        return signer;
    }
}
