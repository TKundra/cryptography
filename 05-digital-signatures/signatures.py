"""
Project 05 · Digital Signatures
================================

Encryption (Project 04) answers "can an eavesdropper read it?"
Signatures answer the OTHER two questions:
  - AUTHENTICITY:    did this really come from Alice?
  - INTEGRITY:       has it been changed since she made it?
  - NON-REPUDIATION: Alice can't later deny she signed it.

Signatures use the SAME key pairs as Project 04, but in the OPPOSITE direction:
  - Encryption: encrypt with PUBLIC key, decrypt with PRIVATE key.
  - Signing:    sign with PRIVATE key,   verify with PUBLIC key.

Intuition: only Alice has her private key, so only she can produce a signature
that verifies against her public key. Anyone can verify; only she can sign.

We use Ed25519 — a modern, fast, hard-to-misuse signature scheme.

Run me:  python signatures.py
"""

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from cryptography.exceptions import InvalidSignature

def line(title=""):
    print("\n" + "=" * 62)
    if title:
        print(title)
        print("=" * 62)

# ---------------------------------------------------------------------------
# 1. Alice signs a message with her PRIVATE key
# ---------------------------------------------------------------------------
def demo_sign_and_verify():
    line("1. Alice signs with her PRIVATE key")

    alice_private = Ed25519PrivateKey.generate()
    alice_public = alice_private.public_key()      # Alice publishes this

    message = b"I, Alice, authorize the release of the funds."
    signature = alice_private.sign(message)

    print(f"message   : {message.decode()}")
    print(f"signature : {signature.hex()}  ({len(signature)} bytes)")
    print("Only someone with Alice's PRIVATE key could have produced this.")

    # 2. Anyone with her PUBLIC key can verify.
    line("2. Anyone verifies with Alice's PUBLIC key")
    try:
        alice_public.verify(signature, message)     # raises if invalid
        print("Bob verifies (message, signature) against Alice's public key -> VALID ✅")
        print("He now knows: it's really from Alice AND wasn't altered.")
    except InvalidSignature:
        print("INVALID ❌ (should not happen here)")

    return alice_public, message, signature

# ---------------------------------------------------------------------------
# 3. Tamper with the message -> verification fails
# ---------------------------------------------------------------------------
def demo_tampered_message(alice_public, message, signature):
    line("3. Tampering breaks the signature")
    forged = b"I, Alice, authorize the release of the funds to Eve."
    print(f"Eve changes the message to:\n  {forged.decode()}")
    print("...but she can't produce a new valid signature (no private key).")
    try:
        alice_public.verify(signature, forged)       # old signature, new message
        print("VALID (should not happen)")
    except InvalidSignature:
        print("verify(old_signature, tampered_message) -> INVALID ❌  tampering caught!")

# ---------------------------------------------------------------------------
# 4. An impostor's signature doesn't verify against Alice's key
# ---------------------------------------------------------------------------
def demo_impostor(alice_public, message):
    line("4. An impostor can't forge Alice's identity")
    eve_private = Ed25519PrivateKey.generate()
    eve_signature = eve_private.sign(message)         # Eve signs with HER key
    print("Eve signs the same message with her OWN private key and claims it's Alice's.")
    try:
        alice_public.verify(eve_signature, message)   # check against ALICE's key
        print("VALID (should not happen)")
    except InvalidSignature:
        print("verify against ALICE's public key -> INVALID ❌  impersonation blocked!")

# ---------------------------------------------------------------------------
# 5. What's really being signed: the HASH of the message
# ---------------------------------------------------------------------------
def demo_hash_then_sign():
    line("5. Under the hood: 'hash-then-sign'")
    print("Signing schemes don't sign the raw bytes of a huge file directly. They:")
    print("""
    1. HASH the message  (Project 01)   -> a small fixed-size digest
    2. Sign the DIGEST with the private key

    Verification hashes the received message the same way and checks it against
    the signature. This is why signatures are fast even for gigabyte files, and
    why the avalanche effect (any change -> different hash) makes tampering obvious.
    """)

# ---------------------------------------------------------------------------
# 6. Signatures vs encryption — don't mix them up
# ---------------------------------------------------------------------------
def demo_summary_table():
    line("6. Encryption vs Signatures (same keys, opposite directions)")
    print("""
                     |  who uses which key       |  what it gives you
    -----------------+---------------------------+-------------------------
    ENCRYPTION       |  encrypt: recipient PUBLIC |  confidentiality
    (Project 04)     |  decrypt: recipient PRIVATE|  (hide the content)
    -----------------+---------------------------+-------------------------
    SIGNATURE        |  sign:    sender PRIVATE   |  authenticity + integrity
    (this project)   |  verify:  sender PUBLIC    |  + non-repudiation
    """)
    print("A message can be BOTH signed (by sender) AND encrypted (to recipient) -> Project 07.")

if __name__ == "__main__":
    print(__doc__)
    alice_public, message, signature = demo_sign_and_verify()
    demo_tampered_message(alice_public, message, signature)
    demo_impostor(alice_public, message)
    demo_hash_then_sign()
    demo_summary_table()
    line()
    print("Done. Next: 06-diffie-hellman (derive a shared secret over a public wire).")
