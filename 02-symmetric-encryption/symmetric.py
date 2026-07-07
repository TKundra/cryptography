"""
Project 02 · Symmetric Encryption (AES-GCM)
===========================================

SYMMETRIC encryption uses ONE shared secret key to both lock (encrypt) and
unlock (decrypt) data. It's fast and is what actually protects your bulk data
everywhere (disk encryption, HTTPS payloads, etc.).

We use AES-256-GCM, an "AEAD" cipher. AEAD = Authenticated Encryption with
Associated Data. It gives you TWO things at once:
  - Confidentiality: the data is hidden.
  - Integrity/authenticity: if anyone flips a single bit, decryption FAILS loudly.
So it's like Project 01's HMAC baked directly into the encryption.

Run me:  python symmetric.py
"""

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def line(title=""):
    print("\n" + "=" * 62)
    if title:
        print(title)
        print("=" * 62)

def show_bytes(label, b):
    print(f"{label:<16}: {b.hex()}  ({len(b)} bytes)")

# ---------------------------------------------------------------------------
# 1. The basic lock / unlock cycle
# ---------------------------------------------------------------------------
def demo_roundtrip():
    line("1. Encrypt then decrypt (the round trip)")

    # A 256-bit (32-byte) random key. This is THE secret. Both sides need it.
    key = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(key)

    # A nonce = "Number used ONCE". 96 bits is standard for GCM.
    # It does NOT need to be secret, but it MUST be unique per encryption.
    import os
    nonce = os.urandom(12)

    plaintext = b"Meet me at the docks at midnight."

    # Encrypt. The last arg is "associated data" (see demo 3); None for now.
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    show_bytes("key", key)
    show_bytes("nonce", nonce)
    print(f"plaintext       : {plaintext}")
    show_bytes("ciphertext", ciphertext)
    print("  (note: ciphertext is longer than plaintext — it includes a built-in")
    print("   16-byte authentication tag, GCM's version of an HMAC)")

    # Decrypt with the SAME key and nonce.
    recovered = aesgcm.decrypt(nonce, ciphertext, None)
    print(f"\ndecrypted       : {recovered}")
    print(f"round trip ok?  : {recovered == plaintext}")

# ---------------------------------------------------------------------------
# 2. Tampering is detected automatically (that's the "authenticated" part)
# ---------------------------------------------------------------------------
def demo_tamper():
    line("2. Tampering is detected — decryption FAILS on any change")
    import os
    key = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, b"Balance: $50", None)

    # Attacker flips one bit in the ciphertext.
    tampered = bytearray(ciphertext)
    tampered[0] ^= 0x01
    tampered = bytes(tampered)
    print("Attacker flips one bit of the ciphertext...")

    try:
        aesgcm.decrypt(nonce, tampered, None)
        print("  decrypted (this should NOT happen)")
    except Exception as e:
        print(f"  decryption raised {type(e).__name__}: tampering rejected. ✅")
        print("  With AES-GCM you can't silently corrupt a message — a plain")
        print("  cipher without authentication (like raw AES-CBC) would NOT catch this.")

# ---------------------------------------------------------------------------
# 3. Associated Data: authenticate context you DON'T want to hide
# ---------------------------------------------------------------------------
def demo_associated_data():
    line("3. Associated Data — bind context without encrypting it")
    import os
    key = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)

    # Example: encrypt a chat message but keep the recipient visible for routing,
    # while still ensuring nobody can swap the recipient without breaking decryption.
    message = b"secret contents"
    header = b"to:bob;msg_id:42"          # visible, but authenticated

    ct = aesgcm.encrypt(nonce, message, header)
    print(f"associated data (visible): {header}")
    print(f"decrypt with correct header -> {aesgcm.decrypt(nonce, ct, header)}")

    try:
        aesgcm.decrypt(nonce, ct, b"to:attacker;msg_id:42")
    except Exception:
        print("decrypt with a SWAPPED header -> rejected ✅ (header is bound to the ciphertext)")

# ---------------------------------------------------------------------------
# 4. The #1 rule: NEVER reuse a nonce with the same key
# ---------------------------------------------------------------------------
def demo_nonce_warning():
    line("4. GOLDEN RULE: unique nonce per message")
    print("Reusing a (key, nonce) pair in GCM is catastrophic — it can leak the")
    print("plaintext XOR and even let an attacker forge messages.")
    print("Fixes: use os.urandom(12) each time, or a strict counter you never repeat.")

# ---------------------------------------------------------------------------
# 5. The core limitation that motivates the rest of the course
# ---------------------------------------------------------------------------
def demo_key_distribution_problem():
    line("5. The KEY DISTRIBUTION problem")
    print("Symmetric crypto is fast and strong — but BOTH sides need the same secret")
    print("key first. How do Alice and Bob agree on a key without meeting in person,")
    print("when the wire between them is being watched?")
    print("  -> Project 04 (asymmetric) and Project 06 (Diffie-Hellman) solve exactly this.")

if __name__ == "__main__":
    print(__doc__)
    demo_roundtrip()
    demo_tamper()
    demo_associated_data()
    demo_nonce_warning()
    demo_key_distribution_problem()
    line()
    print("Done. Next: 03-key-derivation (how do we get a good key from a password?).")
