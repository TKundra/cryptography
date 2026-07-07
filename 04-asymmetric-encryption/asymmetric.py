"""
Project 04 · Asymmetric (Public-Key) Encryption
===============================================

The breakthrough idea: instead of ONE shared secret, each person has a KEY PAIR:
  - a PUBLIC key  -> shared with the world (like your mailbox slot)
  - a PRIVATE key -> kept secret forever  (like the only key to open the mailbox)

The magic property: anything encrypted with someone's PUBLIC key can ONLY be
decrypted with their PRIVATE key.

  Encrypt with Bob's PUBLIC key  ──▶  only Bob's PRIVATE key can decrypt.

This SOLVES the key-distribution problem from Project 02: Alice can send Bob a
secret without ever having shared a password. She just needs his public key,
which is safe to publish anywhere.

Here we use RSA. It's the classic teaching example. (In practice we don't
encrypt big messages directly with RSA — see the "hybrid" note at the end,
which is exactly what Project 07 builds.)

Run me:  python asymmetric.py
"""

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization


def line(title=""):
    print("\n" + "=" * 62)
    if title:
        print(title)
        print("=" * 62)

# ---------------------------------------------------------------------------
# 1. Generate a key PAIR
# ---------------------------------------------------------------------------
def make_keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()      # derived from the private key
    return private_key, public_key

def demo_keypair():
    line("1. A key PAIR: public (shareable) + private (secret)")
    private_key, public_key = make_keypair()

    # A public key is meant to be shared — here's what it looks like serialized.
    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    print("Bob's PUBLIC key (safe to publish anywhere):")
    print(pub_pem.decode().strip())
    print("\nBob's PRIVATE key: NEVER leaves Bob's device. Whoever holds it can decrypt.")
    return private_key, public_key

# ---------------------------------------------------------------------------
# 2. Alice encrypts to Bob using ONLY his public key
# ---------------------------------------------------------------------------
def demo_encrypt_to_bob(bob_private, bob_public):
    line("2. Alice encrypts with Bob's PUBLIC key")
    message = b"Hi Bob, the vault code is 4815."

    # OAEP is the secure padding scheme you should use for RSA encryption.
    ciphertext = bob_public.encrypt(
        message,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    print(f"Alice's message : {message}")
    print(f"ciphertext      : {ciphertext.hex()[:64]}...  ({len(ciphertext)} bytes)")
    print("Alice never had Bob's private key — she only used his PUBLIC key.")

    # 3. Only Bob's PRIVATE key can undo it.
    line("3. Only Bob's PRIVATE key can decrypt")
    recovered = bob_private.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    print(f"Bob decrypts -> {recovered}")
    print(f"round trip ok? {recovered == message}")
    return ciphertext

# ---------------------------------------------------------------------------
# 4. An eavesdropper with only the public key is stuck
# ---------------------------------------------------------------------------
def demo_eavesdropper(bob_public, ciphertext):
    line("4. Eve has the PUBLIC key + ciphertext — and still can't read it")
    print("The public key encrypts but CANNOT decrypt. Without Bob's private key,")
    print("Eve is stuck. That asymmetry is the whole point (hence 'asymmetric').")
    try:
        bob_public.decrypt(
            ciphertext, padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None)
            )
    except Exception as e:
        print(f"Eve tries to decrypt with the public key -> {type(e).__name__} ❌")

# ---------------------------------------------------------------------------
# 5. Why we DON'T use RSA for big data: the hybrid pattern
# ---------------------------------------------------------------------------
def demo_hybrid_note():
    line("5. The catch: RSA is slow & size-limited -> HYBRID encryption")
    print("RSA-2048 can only encrypt ~190 bytes and is slow. So real systems use a")
    print("HYBRID scheme, the best of both worlds:")
    print("""
    1. Generate a random symmetric key K (fast AES key, from Project 02).
    2. Encrypt the big message with K using AES-GCM.        (fast, any size)
    3. Encrypt ONLY the small key K with Bob's RSA public.  (slow, but tiny)
    4. Send: [RSA-encrypted K] + [AES-encrypted message].

    Bob RSA-decrypts K, then AES-decrypts the message.
    """)
    print("This is exactly the shape of end-to-end encryption -> built in Project 07.")

if __name__ == "__main__":
    print(__doc__)
    bob_private, bob_public = demo_keypair()
    ciphertext = demo_encrypt_to_bob(bob_private, bob_public)
    demo_eavesdropper(bob_public, ciphertext)
    demo_hybrid_note()
    line()
    print("Done. Next: 05-digital-signatures (use keys the OTHER way — to prove authorship).")
