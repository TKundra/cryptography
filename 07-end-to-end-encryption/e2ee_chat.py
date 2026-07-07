"""
Project 07 · End-to-End Encryption (the capstone)
=================================================

This is where every previous project clicks together into real E2EE, the exact
recipe behind Signal / WhatsApp / iMessage. We simulate Alice and Bob chatting
through an untrusted SERVER that only ever sees ciphertext.

The pieces we assemble:
  - Ed25519 identity keys ...... Project 05  (WHO are you? sign to prove it)
  - X25519 Diffie-Hellman ...... Project 06  (agree on a shared secret on the wire)
  - Signing the DH public keys . Project 05  (stops the man-in-the-middle attack)
  - HKDF ....................... Project 03  (shared secret -> clean AES key)
  - AES-256-GCM ................ Project 02  (actually encrypt each message)
  - built-in auth tag / hashing  Project 01  (detect any tampering)

Flow:
  1. HANDSHAKE: Alice & Bob each make an ephemeral DH key, SIGN it with their
     long-term identity key, and exchange them via the server. Signatures are
     verified, defeating a middle-man. Both derive the same session key.
  2. MESSAGING: every message is encrypted with AES-GCM under that session key.
     The server relays opaque ciphertext and learns nothing.

Run me:  python e2ee_chat.py
"""

import os
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature

def line(title=""):
    print("\n" + "=" * 66)
    if title:
        print(title)
        print("=" * 66)

def raw_pub(x25519_pub: X25519PublicKey) -> bytes:
    return x25519_pub.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw
    )

# ===========================================================================
# The untrusted SERVER — it only stores and relays opaque blobs.
# It has NO keys and can read NOTHING. This models Signal's servers.
# ===========================================================================
class Server:
    def __init__(self):
        self.mailbox = []                      # list of ciphertext envelopes

    def relay(self, envelope: "Envelope"):
        # The server sees only ciphertext + routing metadata. Prove it:
        print(f"   [SERVER] relaying envelope: nonce={envelope.nonce.hex()[:12]}... "
              f"ciphertext={envelope.ciphertext.hex()[:24]}...  (server sees GIBBERISH)")
        self.mailbox.append(envelope)
        return envelope

@dataclass
class Envelope:
    """What actually travels over the wire for each message."""
    sender: str
    nonce: bytes
    ciphertext: bytes                          # AES-GCM output (incl. auth tag)

# ===========================================================================
# A user (Alice or Bob). Has a long-term identity key pair (Project 05).
# ===========================================================================
class User:
    def __init__(self, name: str):
        self.name = name
        # Long-term IDENTITY key (Ed25519) — this is "who you are". Stable, published.
        self.identity_private = Ed25519PrivateKey.generate()
        self.identity_public = self.identity_private.public_key()
        # Session key, filled in after the handshake.
        self.session_key: bytes | None = None

    # ---- HANDSHAKE STEP A: make an ephemeral DH key and sign it ----
    def start_handshake(self):
        # Ephemeral X25519 key (Project 06) — fresh per session -> forward secrecy.
        self._eph_private = X25519PrivateKey.generate()
        eph_public = self._eph_private.public_key()
        eph_public_bytes = raw_pub(eph_public)

        # SIGN the ephemeral public key with our long-term identity key (Project 05).
        # This is what stops a man-in-the-middle: the receiver checks the signature
        # against our known identity public key, so Eve can't substitute her own key.
        signature = self.identity_private.sign(eph_public_bytes)
        return eph_public_bytes, signature

    # ---- HANDSHAKE STEP B: verify peer's signed key, derive session key ----
    def complete_handshake(self, peer_name, peer_identity_public: Ed25519PublicKey,
                           peer_eph_public_bytes: bytes, peer_signature: bytes):
        # 1. Verify the peer really signed this ephemeral key (authenticity).
        try:
            peer_identity_public.verify(peer_signature, peer_eph_public_bytes)
            print(f"   [{self.name}] verified {peer_name}'s signed key -> AUTHENTIC ✅")
        except InvalidSignature:
            raise SystemExit(f"   [{self.name}] SIGNATURE INVALID — possible MITM! Aborting.")

        # 2. Diffie-Hellman: my ephemeral private + peer's ephemeral public (Project 06).
        peer_eph_public = X25519PublicKey.from_public_bytes(peer_eph_public_bytes)
        shared_secret = self._eph_private.exchange(peer_eph_public)

        # 3. HKDF the raw secret into a clean 32-byte AES key (Project 03 idea).
        self.session_key = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=None, info=b"e2ee-chat-v1",
        ).derive(shared_secret)
        print(f"   [{self.name}] derived session key: {self.session_key.hex()[:24]}...")

    # ---- MESSAGING: encrypt with AES-GCM (Project 02) ----
    def encrypt(self, plaintext: str) -> Envelope:
        aesgcm = AESGCM(self.session_key)
        nonce = os.urandom(12)                 # unique per message (Project 02 rule!)
        # Bind the sender name as associated data so it can't be swapped (Project 02).
        ciphertext = aesgcm.encrypt(nonce, plaintext.encode(), self.name.encode())
        return Envelope(sender=self.name, nonce=nonce, ciphertext=ciphertext)

    def decrypt(self, env: Envelope) -> str:
        aesgcm = AESGCM(self.session_key)
        plaintext = aesgcm.decrypt(env.nonce, env.ciphertext, env.sender.encode())
        return plaintext.decode()

# ===========================================================================
# Run the whole thing
# ===========================================================================
def main():
    print(__doc__)
    server = Server()
    alice, bob = User("Alice"), User("Bob")

    # In reality identity public keys are exchanged/verified ahead of time
    # (address book, QR "safety number", certificate). We assume that's done.
    line("PHASE 1 · AUTHENTICATED HANDSHAKE (DH + signatures)")
    print("Each side makes an ephemeral DH key and SIGNS it with their identity key.\n")

    alice_eph, alice_sig = alice.start_handshake()
    bob_eph, bob_sig = bob.start_handshake()
    print(f"   Alice -> server -> Bob : signed ephemeral key {alice_eph.hex()[:24]}...")
    print(f"   Bob   -> server -> Alice: signed ephemeral key {bob_eph.hex()[:24]}...\n")

    # Each verifies the other's signature, then derives the SAME session key.
    alice.complete_handshake("Bob", bob.identity_public, bob_eph, bob_sig)
    bob.complete_handshake("Alice", alice.identity_public, alice_eph, alice_sig)

    print(f"\n   Same session key on both ends? "
          f"{alice.session_key == bob.session_key}  ✅ (never sent over the wire)")

    line("PHASE 2 · ENCRYPTED MESSAGING (AES-GCM through the untrusted server)")
    conversation = [
        (alice, bob, "Hey Bob! Is this line secure?"),
        (bob, alice, "Yep — the server only sees ciphertext. Try it."),
        (alice, bob, "My bank PIN is 4815. (just testing E2EE!)"),
    ]
    for sender, receiver, text in conversation:
        print(f"\n   {sender.name} types: {text!r}")
        env = sender.encrypt(text)             # encrypt on sender's device
        server.relay(env)                      # server relays opaque bytes
        got = receiver.decrypt(env)            # decrypt on receiver's device
        print(f"   {receiver.name} reads : {got!r}")

    line("PHASE 3 · WHAT THE ATTACKERS SEE")

    # (a) The server / passive eavesdropper only ever had ciphertext.
    print("(a) The SERVER's stored mailbox (all it ever saw):")
    for env in server.mailbox:
        print(f"      from {env.sender}: {env.ciphertext.hex()[:40]}...  <- unreadable")

    # (b) An active tamperer flips a bit -> AES-GCM auth tag rejects it.
    print("\n(b) An attacker tampers with one ciphertext byte in transit:")
    victim = server.mailbox[0]
    broken = bytearray(victim.ciphertext)
    broken[0] ^= 0x01
    tampered = Envelope(victim.sender, victim.nonce, bytes(broken))
    try:
        bob.decrypt(tampered)
        print("      decrypted (should NOT happen)")
    except Exception as e:
        print(f"      Bob's decrypt -> {type(e).__name__}: tampering REJECTED ✅")

    # (c) A man-in-the-middle tries to inject his own key during the handshake.
    print("\n(c) A man-in-the-middle swaps in HIS OWN ephemeral key during handshake:")
    eve = User("Eve")
    eve_eph, _ = eve.start_handshake()
    # Eve forwards her key but must forge Alice's signature over it — she can't.
    forged_sig = eve.identity_private.sign(eve_eph)   # signed by EVE, not Alice
    try:
        bob.complete_handshake("Alice(?)", alice.identity_public, eve_eph, forged_sig)
        print("      handshake accepted (should NOT happen)")
    except SystemExit as e:
        print(f"      {e}")
        print("      -> Bob checked the signature against Alice's REAL identity key")
        print("         and rejected Eve. Signatures defeat the MITM. ✅")

    line("SUMMARY · how the 3 security goals were met")
    print("""
    CONFIDENTIALITY  -> AES-256-GCM (Project 02): server sees only ciphertext.
    INTEGRITY        -> GCM auth tag (Projects 01/02): any tamper -> decrypt fails.
    AUTHENTICITY     -> Ed25519 signatures (Project 05) over the DH keys: no MITM.
    KEY AGREEMENT    -> X25519 Diffie-Hellman (Project 06): shared key never sent.
    KEY QUALITY      -> HKDF (Project 03): raw secret -> uniform AES key.
    FORWARD SECRECY  -> ephemeral DH keys: stealing identity keys later can't
                        decrypt today's recorded messages.

    That is end-to-end encryption. 🎉
    """)

if __name__ == "__main__":
    main()
