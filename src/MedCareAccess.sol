// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// MedCareAccess - Access-control contract.
// Baseline component, reproduced from the BlockMedCare base system
// (Azbeg et al., 2022). Registers patients, devices, access permissions,
// and stores IPFS data hashes with their Umbral capsules on-chain.
contract MedCareAccess {
    struct Patient {
        string name;
        string phone;
        string birthdate;
        uint256 createdAt;
        bool active;
    }

    struct Permission {
        address physician;
        bool read;
        bool write;
        string hashInfo;
    }

    struct EMR {
        string device;
        string dataHash;
        uint256 timestamp;
        string capsule;
    }

    mapping(address => Patient) public patients;
    mapping(address => string[]) public devices;
    mapping(address => Permission[]) public permissions;
    mapping(address => EMR[]) public records;

    event PatientRegistered(address indexed patient);
    event DeviceAdded(address indexed patient, string mac);
    event PermissionGranted(address indexed patient, address indexed physician);
    event DataAdded(address indexed patient, string dataHash);

    function registerPatient(
        string memory name,
        string memory phone,
        string memory birthdate
    ) public {
        patients[msg.sender] = Patient(name, phone, birthdate, block.timestamp, true);
        emit PatientRegistered(msg.sender);
    }

    function addDevice(string memory mac) public {
        require(patients[msg.sender].active, "Not a registered patient");
        devices[msg.sender].push(mac);
        emit DeviceAdded(msg.sender, mac);
    }

    function addPermission(
        address physician,
        bool read,
        bool write,
        string memory hashInfo
    ) public {
        require(patients[msg.sender].active, "Not a registered patient");
        permissions[msg.sender].push(Permission(physician, read, write, hashInfo));
        emit PermissionGranted(msg.sender, physician);
    }

    function addData(
        string memory device,
        string memory dataHash,
        string memory capsule
    ) public {
        require(patients[msg.sender].active, "Not a registered patient");
        records[msg.sender].push(EMR(device, dataHash, block.timestamp, capsule));
        emit DataAdded(msg.sender, dataHash);
    }

    function getRecordCount(address patient) public view returns (uint256) {
        return records[patient].length;
    }
}
