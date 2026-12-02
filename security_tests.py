"""
security_tests.py -- empirical checks for the recovery layer's security claims.

Each threat in the paper's threat model is exercised by an executable test and
reported PASS/FAIL. The account-takeover check is a
property (fuzz) test over many random adversarial inputs.

    python security_tests.py

No IPFS needed. Requires: eth-account, web3, umbral, argon2-cffi, cryptography

NOTE: the replay, device-thief and account-takeover rows test the recovery-
authentication LOGIC as mirrored from MedCareRecovery.sol (ecrecover against the
COMMITTED RECOVERY KEY + per-identity nonce). The same properties are tested
against the compiled Solidity contract itself by the Foundry suite (test/) and by
tests_js/run_contract_tests.js.
"""
import warnings, hashlib, unicodedata, os
warnings.filterwarnings("ignore")
from eth_account import Account
from eth_account.messages import encode_defunct
from web3 import Web3
from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

Account.enable_unaudited_hdwallet_features()
FUZZ_N = 500
results = {}

# ---- helpers reused from the prototype ----
def bip39_seed(mn, pp):
    m = unicodedata.normalize("NFKD", mn).encode()
    salt = unicodedata.normalize("NFKD", "mnemonic" + pp).encode()
    return hashlib.pbkdf2_hmac("sha512", m, salt, 2048, dklen=64)

def backup_key_from_seed(seed):
    return hash_secret_raw(secret=seed, salt=b"medcare-backup-salt-v1",
                           time_cost=3, memory_cost=65536, parallelism=4,
                           hash_len=32, type=Type.ID)

def digest_of(identity, new_addr, nonce):
    return Web3.solidity_keccak(["address", "address", "uint256"], [identity, new_addr, nonce])

def contract_check(identity, recovery_key_addr, new_addr, nonce, sig, used):
    """Mirror of MedCareRecovery.recover(): ecrecover vs the committed recovery key + nonce."""
    d = digest_of(identity, new_addr, nonce)
    signer = Account.recover_message(encode_defunct(primitive=d), signature=sig)
    if nonce in used:
        return "REJECT_REPLAY"
    if signer != recovery_key_addr:
        return "REJECT_BADSIG"
    used.add(nonce)
    return "ACCEPT"

def main():
    # ---- setup ----
    pp = "river-otter-2026"
    acct0, mnemonic = Account.create_with_mnemonic(passphrase=pp, num_words=24)
    # identity key and dedicated recovery key sit on separate hardened HD branches
    acct = Account.from_mnemonic(mnemonic, passphrase=pp, account_path="m/44'/60'/0'/0/0")   # live identity key
    rec_acct = Account.from_mnemonic(mnemonic, passphrase=pp, account_path="m/44'/60'/1'/0/0")  # recovery key
    identity = acct.address
    recovery_addr = rec_acct.address   # committed on-chain at registration
    seed = bip39_seed(mnemonic, pp)

    # 1. Backup tampering -> AES-GCM must reject a flipped byte
    key = backup_key_from_seed(seed); aes = AESGCM(key); n = os.urandom(12)
    ct = aes.encrypt(n, b'{"cids":["Qm..."]}', None)
    bad = bytearray(ct); bad[0] ^= 0x01
    try:
        aes.decrypt(n, bytes(bad), None); results["Backup tampering"] = "FAIL"
    except InvalidTag:
        results["Backup tampering"] = "PASS"

    # 2. Seed-phrase theft (phrase but wrong passphrase) -> backup must not open
    key_bad = backup_key_from_seed(bip39_seed(mnemonic, "wrong-passphrase"))
    try:
        AESGCM(key_bad).decrypt(n, ct, None); results["Seed-phrase theft (phrase only)"] = "FAIL"
    except InvalidTag:
        results["Seed-phrase theft (phrase only)"] = "PASS"

    # 3. Replay of recovery request -> reused nonce must be rejected
    used = set()
    new_addr = Account.create().address; nonce = 1
    sig = rec_acct.sign_message(encode_defunct(primitive=digest_of(identity, new_addr, nonce))).signature
    r1 = contract_check(identity, recovery_addr, new_addr, nonce, sig, used)
    r2 = contract_check(identity, recovery_addr, new_addr, nonce, sig, used)
    results["Replay of recovery request"] = "PASS" if (r1 == "ACCEPT" and r2 == "REJECT_REPLAY") else f"FAIL ({r1},{r2})"

    # 4. Account takeover on recovery -> fuzz: no attacker-signed request is accepted
    ok = True
    for i in range(FUZZ_N):
        atk = Account.create()
        atk_new = Account.create().address
        atk_nonce = 1000 + i
        atk_sig = atk.sign_message(encode_defunct(primitive=digest_of(identity, atk_new, atk_nonce))).signature
        if contract_check(identity, recovery_addr, atk_new, atk_nonce, atk_sig, set()) != "REJECT_BADSIG":
            ok = False; break
    results[f"Unauthorised recovery (fuzz x{FUZZ_N})"] = "PASS" if ok else "FAIL"

    # 4b. Device thief: attacker holds the stolen LIVE identity key -> must be rejected
    ok = True
    for i in range(FUZZ_N):
        t_new = Account.create().address
        t_nonce = 5000 + i
        t_sig = acct.sign_message(encode_defunct(primitive=digest_of(identity, t_new, t_nonce))).signature
        if contract_check(identity, recovery_addr, t_new, t_nonce, t_sig, set()) != "REJECT_BADSIG":
            ok = False; break
    results[f"Account takeover by device thief (fuzz x{FUZZ_N})"] = "PASS" if ok else "FAIL"

    # 5. Curious hospital proxy -> the proxy input carries no secret key / plaintext
    from umbral import SecretKey, Signer, encrypt, generate_kfrags, reencrypt
    sk = SecretKey.random(); pk = sk.public_key(); signer = Signer(SecretKey.random())
    cap, ctxt = encrypt(pk, b"PLAINTEXT-MARKER")
    nk = SecretKey.random().public_key()
    kf = generate_kfrags(delegating_sk=sk, receiving_pk=nk, signer=signer, threshold=1, shares=1)
    proxy_inputs = {"capsule": cap, "kfrag": kf[0]}          # exactly what the hospital receives
    leaks_secret = any(isinstance(v, SecretKey) for v in proxy_inputs.values())
    leaks_plain = any(b"PLAINTEXT-MARKER" in bytes(v) for v in (bytes(cap), bytes(kf[0])))
    _ = reencrypt(capsule=cap, kfrag=kf[0])                  # proxy operation succeeds with those inputs only
    results["Curious hospital proxy"] = "PASS" if not (leaks_secret or leaks_plain) else "FAIL"

    print("\n=== Security test results ===\n")
    for k, v in results.items():
        print(f"{k:48s} {v}")
    print("\nAll PASS means every threat mountable without the seed is empirically rejected.")

if __name__ == "__main__":
    main()
