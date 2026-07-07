"""
Project 03 · Key Derivation Functions (KDFs)
============================================

Project 02 needed a random 32-byte key. But humans remember PASSWORDS, not
32 random bytes. A KDF bridges that gap: it stretches a weak, low-entropy
password into a strong, fixed-size key — and does so DELIBERATELY SLOWLY so
attackers can't guess billions of passwords per second.

Two jobs a KDF does:
  A) "Encrypt this file with my password"  -> password -> encryption key
  B) "Store this login password safely"    -> password -> verifier to save

Key ingredients:
  - SALT: random bytes added per-password so two identical passwords produce
          different outputs (defeats precomputed "rainbow table" attacks).
  - WORK FACTOR: how slow/expensive it is (iterations, memory). Higher = safer
          but slower. Tuned so a legit login takes ~0.1-0.5s.

Run me:  python kdf.py
"""

import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


def line(title=""):
    print("\n" + "=" * 62)
    if title:
        print(title)
        print("=" * 62)

# ---------------------------------------------------------------------------
# 1. PBKDF2: password -> key, via many rounds of HMAC
# ---------------------------------------------------------------------------
def demo_pbkdf2():
    line("1. PBKDF2 — turn a password into a 32-byte key")
    password = b"correct horse battery staple"
    salt = os.urandom(16)                       # store this alongside the output

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,                              # want a 256-bit key (for AES-256)
        salt=salt,
        iterations=600_000,                     # OWASP-ish 2023 guidance for SHA-256
    )
    key = kdf.derive(password)

    print(f"password  : {password.decode()}")
    print(f"salt      : {salt.hex()}")
    print(f"iterations: 600,000  (the 'work factor' — makes guessing slow)")
    print(f"derived key: {key.hex()}  <- feed THIS into AES-GCM from Project 02")

# ---------------------------------------------------------------------------
# 2. Salt is what makes identical passwords produce different keys
# ---------------------------------------------------------------------------
def demo_salt_matters():
    line("2. Why the SALT matters")
    password = b"password123"

    def derive(salt):
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=200_000
        )
        return kdf.derive(password)

    salt_a, salt_b = os.urandom(16), os.urandom(16)
    key_a, key_b = derive(salt_a), derive(salt_b)

    print(f"same password, salt A -> {key_a.hex()[:32]}...")
    print(f"same password, salt B -> {key_b.hex()[:32]}...")
    print(f"keys identical? {key_a == key_b}")
    print("Different salts => different keys. So two users with the same password")
    print("get different stored hashes, and precomputed 'rainbow tables' are useless.")

# ---------------------------------------------------------------------------
# 3. scrypt: memory-hard, resists GPU/ASIC cracking better than PBKDF2
# ---------------------------------------------------------------------------
def demo_scrypt():
    line("3. scrypt — a 'memory-hard' KDF")
    password = b"correct horse battery staple"
    salt = os.urandom(16)

    kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)  # n = CPU/memory cost
    key = kdf.derive(password)

    print(f"scrypt key: {key.hex()}")
    print("PBKDF2 only burns CPU time; attackers with GPUs/ASICs parallelize it cheaply.")
    print("scrypt (and Argon2, the modern winner) also demand lots of MEMORY, which is")
    print("expensive to parallelize — so cracking rigs get far less bang for the buck.")

# ---------------------------------------------------------------------------
# 4. Verifying a login password (the storage use-case)
# ---------------------------------------------------------------------------
def demo_password_verification():
    line("4. Storing & verifying a login password")

    # At SIGN-UP: derive from the password, store (salt + derived output).
    salt = os.urandom(16)
    def derive(pw):
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=200_000
        )
        return kdf.derive(pw)

    stored = derive(b"hunter2")                 # never store the raw password!
    print(f"DB stores  ->  salt={salt.hex()[:16]}...  hash={stored.hex()[:16]}...")

    # At LOGIN: re-derive from the attempt and compare in constant time.
    import hmac
    for attempt in [b"wrong", b"hunter2"]:
        ok = hmac.compare_digest(derive(attempt), stored)
        print(f"login attempt {attempt!r:<10} -> {'GRANTED ✅' if ok else 'DENIED ❌'}")

    print("\nNote: real apps should prefer a dedicated password hash like Argon2id")
    print("(e.g. the `argon2-cffi` library) which bundles salt + params for you.")

if __name__ == "__main__":
    print(__doc__)
    demo_pbkdf2()
    demo_salt_matters()
    demo_scrypt()
    demo_password_verification()
    line()
    print("Done. Next: 04-asymmetric-encryption (key PAIRS — no shared secret needed).")
