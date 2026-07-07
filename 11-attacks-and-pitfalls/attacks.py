"""
Project 11 · Attacks & Pitfalls (learn by BREAKING it)
======================================================

You don't really trust cryptography until you've watched it shatter when used
wrong. Every break here comes from MISUSING a correct primitive — the algorithms
are fine; the way they're wired up is not. These are real bug classes that have
sunk real systems.

Each demo does an ACTUAL attack in code:
  1. Nonce reuse       -> two-time pad: recover plaintext with no key.
  2. ECB mode          -> ciphertext leaks the plaintext's patterns.
  3. Malleability      -> tamper with a plaintext you can't even read (no MAC).
  4. Timing side-channel -> steal a secret tag one byte at a time.

Run me:  python attacks.py
"""

import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def line(title=""):
    print("\n" + "=" * 64)
    if title:
        print(title)
        print("=" * 64)


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def ctr_encrypt(key, nonce, data):
    enc = Cipher(algorithms.AES(key), modes.CTR(nonce)).encryptor()
    return enc.update(data) + enc.finalize()


# ===========================================================================
# 1. NONCE REUSE — the "two-time pad". Reusing (key, nonce) is catastrophic.
# ===========================================================================
def demo_nonce_reuse():
    line("1. Nonce reuse -> recover plaintext with NO key")
    key = os.urandom(32)
    nonce = os.urandom(16)                        # the SAME nonce used twice = the bug

    # A stream cipher makes a keystream KS from (key, nonce), then ct = pt XOR KS.
    # Reuse the nonce and both messages are XORed with the SAME KS.
    p1 = b"Hello Alice, the code is 1234567"
    p2 = b"Hi Bob!! Please wire the money..."
    L = max(len(p1), len(p2))                     # pad to equal length for a clean XOR demo
    p1, p2 = p1.ljust(L), p2.ljust(L)
    c1 = ctr_encrypt(key, nonce, p1)
    c2 = ctr_encrypt(key, nonce, p2)              # <-- reused nonce!

    # Attacker (no key!) XORs the two ciphertexts. The keystream cancels out:
    #   c1 XOR c2 = (p1 XOR KS) XOR (p2 XOR KS) = p1 XOR p2
    leaked = xor(c1, c2)
    print(f"  c1 XOR c2 = p1 XOR p2  (keystream cancels): {leaked.hex()[:32]}...")

    # If the attacker knows/guesses ONE plaintext, the other falls out instantly.
    recovered_p2 = xor(leaked, p1)
    print(f"  attacker knows p1, computes p2 = (c1^c2)^p1:")
    print(f"     recovered p2 -> {recovered_p2}")
    print(f"     correct?     -> {recovered_p2 == p2}   💥 plaintext stolen, no key needed")
    print("  FIX: never reuse a (key, nonce) pair. Fresh random nonce per message (Proj 02/08).")


# ===========================================================================
# 2. ECB MODE — encrypts each block independently, so patterns survive.
# ===========================================================================
def demo_ecb_patterns():
    line("2. ECB mode -> identical plaintext blocks = identical ciphertext blocks")
    key = os.urandom(32)

    # Two identical 16-byte blocks + a different one.
    block = b"YELLOW SUBMARINE"                    # exactly 16 bytes
    plaintext = block + block + b"different_block!"
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    ct = enc.update(plaintext) + enc.finalize()

    blocks = [ct[i:i + 16].hex() for i in range(0, len(ct), 16)]
    print("  plaintext = [ 'YELLOW SUBMARINE' | 'YELLOW SUBMARINE' | 'different_block!' ]")
    for i, b in enumerate(blocks):
        print(f"     ciphertext block {i}: {b}")
    print(f"  block 0 == block 1 ? {blocks[0] == blocks[1]}  💥 the repetition LEAKS through")
    print("  This is the famous 'ECB penguin': encrypting an image still shows the picture.")
    print("  FIX: never use ECB. Use an AEAD mode like AES-GCM (Project 02).")


# ===========================================================================
# 3. MALLEABILITY — without a MAC, an attacker edits plaintext they can't read.
# ===========================================================================
def demo_malleability():
    line("3. Malleability -> tamper with unreadable ciphertext (no authentication)")
    key = os.urandom(32)
    nonce = os.urandom(16)

    plaintext = b"amount=0000100;to=bob"          # a bank transfer, encrypted
    ct = ctr_encrypt(key, nonce, plaintext)
    print(f"  Alice sends (encrypted): {ct.hex()[:32]}...")
    print("  Attacker can't READ it, but knows the format 'amount=0000100;to=bob'.")

    # In a stream cipher, flipping ciphertext bit i flips plaintext bit i.
    # Attacker changes 'amount=0000100' -> 'amount=9999100' without the key.
    original = b"amount=0000100"
    desired = b"amount=9999100"
    forged = bytearray(ct)
    for i in range(len(original)):
        forged[i] ^= original[i] ^ desired[i]     # patch the keystream-masked bytes

    dec = ctr_encrypt(key, nonce, bytes(forged))   # CTR decrypt == encrypt
    print(f"  Attacker flips bytes -> receiver decrypts: {dec}  💥 amount changed!")

    # Now the SAME attack against AES-GCM (authenticated) is caught.
    aead = AESGCM(key)
    n = os.urandom(12)
    gcm_ct = bytearray(aead.encrypt(n, plaintext, None))
    gcm_ct[0] ^= 0x01
    try:
        aead.decrypt(n, bytes(gcm_ct), None)
    except Exception as e:
        print(f"  Same tamper vs AES-GCM -> {type(e).__name__}: REJECTED ✅")
    print("  FIX: always use AUTHENTICATED encryption (AEAD). Encryption != integrity.")


# ===========================================================================
# 4. TIMING SIDE-CHANNEL — a comparison that early-exits leaks the secret.
# ===========================================================================
def demo_timing_attack():
    line("4. Timing side-channel -> steal a secret tag byte by byte")
    secret_tag = os.urandom(8)

    # An INSECURE comparator: it stops at the first mismatched byte. The number of
    # bytes that MATCHED before it bailed (a stand-in for elapsed time) leaks how
    # much of the guess was correct. Real attacks measure nanoseconds; we count
    # matched bytes so the demo is deterministic — the leak is the same idea.
    def insecure_equals(guess, actual):
        matched = 0
        for g, a in zip(guess, actual):
            if g != a:
                break                              # <-- early exit = the leak
            matched += 1
        return (matched == len(actual), matched)

    print(f"  secret tag (unknown to attacker): {secret_tag.hex()}")
    recovered = bytearray(len(secret_tag))
    for pos in range(len(secret_tag)):
        best_byte, best_count = 0, -1
        for candidate in range(256):
            recovered[pos] = candidate
            _, count = insecure_equals(bytes(recovered), secret_tag)
            if count > best_count:                 # more bytes compared = correct so far
                best_count, best_byte = count, candidate
        recovered[pos] = best_byte
    print(f"  attacker recovers it via timing:  {bytes(recovered).hex()}")
    print(f"  match? {bytes(recovered) == secret_tag}  💥 secret extracted, one byte at a time")
    print("  FIX: constant-time comparison (hmac.compare_digest) — always checks every byte.")


# ===========================================================================
# 5. A field guide to other classic pitfalls
# ===========================================================================
def demo_more_pitfalls():
    line("5. More pitfalls worth knowing by name")
    print("""
    PADDING ORACLE   — if decryption reveals 'bad padding' vs 'bad MAC' differently,
                       an attacker decrypts CBC ciphertext byte-by-byte. (Use AEAD.)
    DOWNGRADE ATTACK — attacker forces old/weak algorithms (SSL2, export ciphers).
                       (Disable legacy; enforce minimum versions.)
    TEXTBOOK RSA     — RSA without OAEP padding is deterministic & malleable. (Proj 04.)
    MAC-THEN-ENCRYPT ordering bugs — prefer 'encrypt-then-MAC', or just use AEAD.
    WEAK KDF PARAMS  — too few PBKDF2 iterations = crackable passwords. (Proj 03.)
    HARDCODED KEYS / IVs — a static key or IV in source code defeats everything.
    ROLL-YOUR-OWN    — the #1 pitfall. Use vetted libraries & protocols (this whole course).
    """)


if __name__ == "__main__":
    print(__doc__)
    demo_nonce_reuse()
    demo_ecb_patterns()
    demo_malleability()
    demo_timing_attack()
    demo_more_pitfalls()
    line()
    print("Done. Next: 12-encrypted-file-cli (build a real tool with what you've learned).")
