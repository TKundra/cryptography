"""
Project 06 · Diffie-Hellman Key Exchange (X25519)
=================================================

Here's a near-magical result: two people can agree on a shared secret key while
shouting their entire conversation across a crowded room — and an eavesdropper
who hears EVERYTHING still cannot compute the secret.

That's Diffie-Hellman (DH). Each side:
  1. makes an ephemeral key pair,
  2. sends the other their PUBLIC key (over the open wire),
  3. combines (their own PRIVATE) + (the other's PUBLIC) to compute the SAME
     shared secret.

The math guarantees:  Alice_priv x Bob_pub  ==  Bob_priv x Alice_pub
...but an eavesdropper with only the two public keys can't get there.

We use X25519, the modern elliptic-curve DH. The shared secret is then run
through a KDF (Project 03 idea) to produce a clean symmetric key for AES-GCM.

Run me:  python dh.py
"""

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

def line(title=""):
    print("\n" + "=" * 62)
    if title:
        print(title)
        print("=" * 62)

def kdf(shared_secret, info=b"e2ee demo"):
    """Turn the raw DH output into a uniform 32-byte AES key using HKDF."""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info
    ).derive(shared_secret)

# ---------------------------------------------------------------------------
# 1 & 2. Each party generates a key pair and swaps public keys
# ---------------------------------------------------------------------------
def demo_exchange():
    line("1. Each side generates an (ephemeral) key pair")
    alice_private = X25519PrivateKey.generate()
    bob_private = X25519PrivateKey.generate()

    alice_public = alice_private.public_key()
    bob_public = bob_private.public_key()

    def pub_hex(pub):
        from cryptography.hazmat.primitives import serialization
        return pub.public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw
        ).hex()

    print(f"Alice public: {pub_hex(alice_public)}")
    print(f"Bob   public: {pub_hex(bob_public)}")

    line("2. They swap PUBLIC keys over the open wire (Eve sees both)")
    print("Only the PUBLIC keys travel. The private keys never leave their devices.")

    # ---- 3. Each computes the SAME shared secret ----
    line("3. Each computes the shared secret independently")
    # Alice: her private + Bob's public
    alice_shared = alice_private.exchange(bob_public)
    # Bob:   his private + Alice's public
    bob_shared = bob_private.exchange(alice_public)

    print(f"Alice computes (alice_priv x bob_pub) : {alice_shared.hex()}")
    print(f"Bob   computes (bob_priv x alice_pub) : {bob_shared.hex()}")
    print(f"\nSame secret on both sides? {alice_shared == bob_shared}  ✅")
    print("They never transmitted this value — they each DERIVED it.")

    return alice_private, alice_public, bob_private, bob_public, alice_shared

# ---------------------------------------------------------------------------
# 4. Derive a real AES key and use it
# ---------------------------------------------------------------------------
def demo_use_key(shared_secret):
    line("4. Turn the shared secret into an AES key and encrypt")
    key = kdf(shared_secret)
    print(f"HKDF(shared secret) -> AES key: {key.hex()}")

    import os
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ct = aesgcm.encrypt(nonce, b"Now we can talk privately!", None)
    print(f"encrypted with the derived key -> {ct.hex()[:48]}...")
    print(f"Bob decrypts -> {aesgcm.decrypt(nonce, ct, None)}")

# ---------------------------------------------------------------------------
# 5. The eavesdropper is stuck
# ---------------------------------------------------------------------------
def demo_eve(alice_public, bob_public):
    line("5. Why Eve (who saw BOTH public keys) can't compute the secret")
    print("Eve has alice_public and bob_public. To finish the exchange she'd need")
    print("ONE of the private keys. Recovering a private key from a public key is the")
    print("'discrete log problem' on curve25519 — computationally infeasible.")
    print("She can combine two PUBLIC keys all she likes; the math doesn't work without")
    print("a private half. So she's locked out. 🔒")

# ---------------------------------------------------------------------------
# 6. The remaining danger: man-in-the-middle
# ---------------------------------------------------------------------------
def demo_mitm_warning():
    line("6. IMPORTANT caveat: DH alone doesn't stop a man-in-the-middle")
    print("""
    Plain DH protects against a PASSIVE eavesdropper. But an ACTIVE attacker who
    can intercept and REPLACE messages can do this:

        Alice  <══ shares key K1 ══>  Eve  <══ shares key K2 ══>  Bob

    Eve runs a separate DH with each side, decrypting and re-encrypting in the
    middle. Neither Alice nor Bob notices.

    THE FIX: authenticate the public keys — e.g. SIGN them (Project 05) with a
    long-term identity key, or verify a safety number / fingerprint out-of-band.
    'Authenticated key exchange' = DH + signatures. That's what real protocols
    (TLS 1.3, the Signal protocol) do, and what Project 07 wires together.
    """)

if __name__ == "__main__":
    print(__doc__)
    a_priv, a_pub, b_priv, b_pub, shared = demo_exchange()
    demo_use_key(shared)
    demo_eve(a_pub, b_pub)
    demo_mitm_warning()
    line()
    print("Done. Next: 07-end-to-end-encryption — assemble EVERYTHING into real E2EE.")
