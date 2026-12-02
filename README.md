# medcare-recovery-tests

Contracts and security tests for the key-recovery and data re-keying layer of
**BlockMedCare** (IoT + permissioned Ethereum + IPFS + Umbral proxy re-encryption),
accompanying the paper *Secure Key Recovery and Data Re-Keying for IoT-Blockchain
Healthcare Systems* (ICICT 2027).

## Contents

| Path | What it is |
|---|---|
| `src/MedCareRecovery.sol` | Recovery contract deployed on Sepolia (`0xDd430C092e6e3C1e6E4D3595d21ccd6deA430855`); compiled with solc 0.8.20, optimizer off, its runtime bytecode is identical to the deployed bytecode (ignoring the metadata hash). At registration the identity commits the address of a dedicated recovery key; `recover` re-binds a new identity key only on a signature from that recovery key, with per-identity nonce replay protection and a `RecoveryPerformed` event. |
| `src/MedCareAccess.sol` | Access-control contract of the base system (Azbeg et al., 2022). |
| `extensions/MedCareRecoveryRotation.sol` | **Proposed extension, not deployed.** Recovery-key rotation inside `recover`, a standalone `rotate`, and chain-id/contract-address domain separation. |
| `test/MedCareRecovery.t.sol` | Foundry unit and fuzz tests (500 runs, `foundry.toml`). |
| `tests_js/run_contract_tests.js` | Same properties tested on the compiled contracts without Foundry (solc 0.8.20 + Ganache), including the rotation extension and gas measurements. |
| `security_tests.py` | Python checks: backup tampering, passphrase-less seed theft, replay, unauthorised recovery, device thief (stolen live identity key), curious hospital proxy. |

## Run

```bash
# Foundry tests
forge install foundry-rs/forge-std && forge test -vv

# Contract tests without Foundry (Node 18+)
cd tests_js && npm install && node run_contract_tests.js

# Python security tests (no IPFS node needed)
pip install eth-account web3 umbral argon2-cffi cryptography
python security_tests.py
```

`run_contract_tests.js` ends with `All checks PASS` and prints the gas used. In a local run,
`MedCareRecovery` uses 91,014 gas to register and about 65,300 to recover (the paper reports
91,014 and 65,279), and recovery with rotation about 4,800 more. The mined Sepolia recovery
transaction (0x51c975...0ac025) used 154,499 gas on-chain (see the paper); we have not isolated why it
exceeds the local figure.

`security_tests.py` ends with every row `PASS`:

```
Backup tampering                                 PASS
Seed-phrase theft (phrase only)                  PASS
Replay of recovery request                       PASS
Unauthorised recovery (fuzz x500)                PASS
Account takeover by device thief (fuzz x500)     PASS
Curious hospital proxy                           PASS
```

## Relation to the paper

The tests back the security-validation paragraph of the paper: account takeover by a
device thief holding the live identity key, unauthorised recovery, replay, malformed
calls, registration front-running, backup tampering, passphrase-less seed theft and the
curious proxy. Sepolia addresses and transaction hashes are given in the paper and can be
checked on a block explorer.

## Scope and limitations

- The rotation extension is a proposal; it is tested here but was not deployed on Sepolia.
- The Python tests mirror the contract's authentication logic; the Solidity behaviour is
  tested by the Foundry and `tests_js` suites.
- Prototype and benchmark scripts (key regeneration, Argon2id backup, IPFS, re-keying,
  latency measurements) are not part of this repository.
- Validation is empirical, not a formal proof. Performance numbers in the paper were
  measured on a single development machine.
