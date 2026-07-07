"""
Project 01 · Hashing & Integrity
================================

A HASH is a one-way "fingerprint" of data:
  - Same input  -> always the same fixed-size output (deterministic).
  - Tiny change -> completely different output (the "avalanche effect").
  - You CANNOT reverse it back into the original (one-way).

An HMAC is a hash mixed with a SECRET KEY. A plain hash proves *integrity*
("this data wasn't changed"), but anyone can compute it. An HMAC also proves
*authenticity* ("this came from someone who knows the key").

Run me:  python hashing.py
"""

import hashlib
import hmac
import secrets

def line(title=""):
    print("\n" + "=" * 62)
    if title:
        print(title)
        print("=" * 62)

# ---------------------------------------------------------------------------
# 1. A hash is a deterministic fingerprint
# ---------------------------------------------------------------------------
def demo_deterministic():
    """.encode() turns text into bytes; hashing works on bytes, not strings"""
    line("1. A hash is a DETERMINISTIC fingerprint")
    message = "Attack at dawn"
    
    digest1 = hashlib.sha256(message.encode()).hexdigest()
    digest2 = hashlib.sha256(message.encode()).hexdigest()

    print(f"message      : {message!r}")
    print(f"sha256 (try1): {digest1}")
    print(f"sha256 (try2): {digest2}")
    print(f"identical?   : {digest1 == digest2}  <- same input, same hash, always")
    print(f"length       : {len(digest1)} hex chars = 256 bits, no matter the input size")

# ---------------------------------------------------------------------------
# 2. The avalanche effect: one changed letter => totally different hash
# ---------------------------------------------------------------------------
def demo_avalanche():
    line("2. The AVALANCHE effect")
    a = "Attack at dawn"
    b = "Attack at dusk"

    ha = hashlib.sha256(a.encode()).hexdigest()
    hb = hashlib.sha256(b.encode()).hexdigest()

    print(f"{a!r} -> {ha}")
    print(f"{b!r} -> {hb}")

    # Count how many hex characters differ.
    differing = sum(1 for x, y in zip(ha, hb) if x != y)
    print(f"\n{differing} of {len(ha)} hex characters differ from a one-word change.")
    print("This is why a hash detects ANY tampering, however small.")

# ---------------------------------------------------------------------------
# 3. Real use: verify a file/download wasn't corrupted or swapped
# ---------------------------------------------------------------------------
def demo_integrity_check():
    line("3. Integrity check (like verifying a download)")
    downloaded = b"the-linux-iso-contents-pretend-this-is-4GB"

    published_checksum = hashlib.sha256(downloaded).hexdigest()
    print(f"publisher says the SHA-256 should be:\n  {published_checksum}")

    # Simulate a corrupted / maliciously-swapped download. Added extra '!'
    tampered = b"the-linux-iso-contents-pretend-this-is-4GB!"
    tampered_checksum = hashlib.sha256(tampered).hexdigest()
    
    print(f"\nour downloaded copy hashes to:\n  {tampered_checksum}")
    print(f"\nmatch? {published_checksum == tampered_checksum}  -> REJECT: file was altered!")

# ---------------------------------------------------------------------------
# 4. HMAC: a keyed hash proves WHO sent it (authenticity)
# ---------------------------------------------------------------------------
def demo_hmac():
    line("4. HMAC — proving authenticity with a shared secret key")

    # Alice and Bob agreed on this secret key beforehand.
    shared_key = secrets.token_bytes(32)
    message = b"Transfer $100 to Bob"

    # Alice attaches a "tag" computed with the key.
    tag = hmac.new(shared_key, message, hashlib.sha256).hexdigest()
    print(f"message : {message}")
    print(f"HMAC tag: {tag}")

    # Bob recomputes the tag with the same key and compares.
    expected = hmac.new(shared_key, message, hashlib.sha256).hexdigest()
    
    # Use compare_digest to avoid timing attacks (constant-time comparison).
    print(f"\nBob verifies: {hmac.compare_digest(tag, expected)}  (has the key -> valid)")

    # An attacker who changes the message but lacks the key cannot forge the tag.
    forged = b"Transfer $100 to Attacker"
    forged_ok = hmac.compare_digest(
        hmac.new(shared_key, forged, hashlib.sha256).hexdigest(), tag
    )
    print(f"attacker tampered message, reusing old tag -> valid? {forged_ok}  (REJECTED)")

# ---------------------------------------------------------------------------
# 5. Why you should NEVER store passwords with a plain hash
# ---------------------------------------------------------------------------
def demo_password_note():
    line("5. Passwords: plain SHA-256 is NOT enough")
    pw = "hunter2"
    print(f"sha256('{pw}') = {hashlib.sha256(pw.encode()).hexdigest()}")
    print("Problem: it's fast to brute-force and identical passwords give identical")
    print("hashes. Real password storage needs a SALT + a slow KDF -> see Project 03.")

if __name__ == "__main__":
    print(__doc__)
    demo_deterministic()
    demo_avalanche()
    demo_integrity_check()
    demo_hmac()
    demo_password_note()
    line()
    print("Done. Next: 02-symmetric-encryption (now let's HIDE data, not just fingerprint it).")
