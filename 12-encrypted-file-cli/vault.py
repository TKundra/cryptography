"""
Project 12 · Encrypted File CLI ("vault")
=========================================

The capstone TOOL. Everything so far has been demos — this is a real, usable
command-line program that encrypts and decrypts files with a password. It's the
kind of thing you'd actually reach for to protect a backup or a secrets file.

It combines the safe patterns from the whole course:
  - scrypt KDF (Project 03) ....... password + salt -> strong 256-bit key
  - AES-256-GCM (Project 02) ...... authenticated encryption of the file
  - CSPRNG (Project 08) ........... fresh random salt + nonce every time
  - AEAD associated data (Proj 02)  the file header is authenticated too
  - integrity (Projects 01/11) .... a wrong password or any tampering -> clean error

FILE FORMAT (all in one output file):
  ┌────────────┬──────────┬───────────┬───────────────────────────┐
  │ MAGIC (4B) │ SALT(16B)│ NONCE(12B)│ CIPHERTEXT + GCM TAG (…)  │
  └────────────┴──────────┴───────────┴───────────────────────────┘
  The salt & nonce are NOT secret — they must be stored to decrypt later.
  Only the password is secret.

USAGE:
  python vault.py encrypt  secret.txt  secret.txt.vault
  python vault.py decrypt  secret.txt.vault  recovered.txt
  python vault.py demo          # run a self-contained round-trip demo (no files needed)

You'll be prompted for the password (it isn't echoed or stored anywhere).
"""

import argparse
import getpass
import os
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.exceptions import InvalidTag

MAGIC = b"VLT1"          # 4-byte file marker + format version
SALT_LEN = 16
NONCE_LEN = 12
# scrypt work factors: n is the CPU/memory cost. 2**15 ~ a fraction of a second.
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**15, 8, 1

def derive_key(password: str, salt: bytes) -> bytes:
    """Password + salt -> 32-byte key, via the scrypt KDF (Project 03)."""
    kdf = Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    return kdf.derive(password.encode())

def encrypt_bytes(plaintext: bytes, password: str) -> bytes:
    """Return a self-contained encrypted blob: MAGIC | salt | nonce | ciphertext."""
    salt = os.urandom(SALT_LEN)                   # unique per file (Project 08)
    nonce = os.urandom(NONCE_LEN)                 # unique per encryption (Project 02)
    key = derive_key(password, salt)

    header = MAGIC + salt + nonce
    # Authenticate the header as associated data so it can't be swapped (Project 02).
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, header)
    return header + ciphertext

def decrypt_bytes(blob: bytes, password: str) -> bytes:
    """Reverse encrypt_bytes. Raises on wrong password OR any tampering."""
    if blob[:4] != MAGIC:
        raise ValueError("not a vault file (bad magic bytes)")
    salt = blob[4:4 + SALT_LEN]
    nonce = blob[4 + SALT_LEN:4 + SALT_LEN + NONCE_LEN]
    header = blob[:4 + SALT_LEN + NONCE_LEN]
    ciphertext = blob[4 + SALT_LEN + NONCE_LEN:]

    key = derive_key(password, salt)
    # If the password is wrong OR bytes were altered, the GCM tag check fails here.
    return AESGCM(key).decrypt(nonce, ciphertext, header)

# ---------------------------------------------------------------------------
# CLI command handlers
# ---------------------------------------------------------------------------
def cmd_encrypt(args):
    with open(args.infile, "rb") as f:
        plaintext = f.read()
    password = getpass.getpass("Password to encrypt with: ")
    if password != getpass.getpass("Confirm password: "):
        sys.exit("Passwords don't match. Aborting.")
    blob = encrypt_bytes(plaintext, password)
    with open(args.outfile, "wb") as f:
        f.write(blob)
    print(f"✅ Encrypted {len(plaintext)} bytes -> {args.outfile} ({len(blob)} bytes)")
    print("   (stores salt + nonce in the clear; only your password unlocks it)")

def cmd_decrypt(args):
    with open(args.infile, "rb") as f:
        blob = f.read()
    password = getpass.getpass("Password to decrypt with: ")
    try:
        plaintext = decrypt_bytes(blob, password)
    except InvalidTag:
        sys.exit("❌ Decryption failed: wrong password or the file was tampered with.")
    except ValueError as e:
        sys.exit(f"❌ {e}")
    with open(args.outfile, "wb") as f:
        f.write(plaintext)
    print(f"✅ Decrypted -> {args.outfile} ({len(plaintext)} bytes)")

def cmd_demo(args):
    """Self-contained round trip so you can see it work without creating files."""
    print(__doc__)
    print("\n" + "=" * 60 + "\nSELF-TEST DEMO (no files, fixed password 'hunter2')\n" + "=" * 60)
    secret = b"Dear diary, the treasure is buried under the old oak tree."
    pw = "hunter2"

    blob = encrypt_bytes(secret, pw)
    print(f"\nplaintext        : {secret}")
    print(f"encrypted blob   : {blob[:4]!r} + salt(16) + nonce(12) + ciphertext")
    print(f"                   {blob.hex()[:64]}...  ({len(blob)} bytes total)")

    recovered = decrypt_bytes(blob, pw)
    print(f"\ndecrypt (right pw): {recovered}")
    print(f"round trip ok?   : {recovered == secret}  ✅")

    print("\n-- wrong password --")
    try:
        decrypt_bytes(blob, "wrongpassword")
    except InvalidTag:
        print("decrypt('wrongpassword') -> InvalidTag: rejected ✅")

    print("\n-- tampered file (flip one ciphertext byte) --")
    broken = bytearray(blob)
    broken[-1] ^= 0x01
    try:
        decrypt_bytes(bytes(broken), pw)
    except InvalidTag:
        print("decrypt(tampered) -> InvalidTag: rejected ✅  (integrity, Projects 01/11)")

    print("\nTry the real CLI:")
    print("  python vault.py encrypt <infile> <outfile.vault>")
    print("  python vault.py decrypt <outfile.vault> <recovered>")

def build_parser():
    p = argparse.ArgumentParser(
        description="Encrypt/decrypt a file with a password (scrypt + AES-256-GCM).")
    sub = p.add_subparsers(dest="command", required=True)

    pe = sub.add_parser("encrypt", help="encrypt a file")
    pe.add_argument("infile"); pe.add_argument("outfile")
    pe.set_defaults(func=cmd_encrypt)

    pd = sub.add_parser("decrypt", help="decrypt a .vault file")
    pd.add_argument("infile"); pd.add_argument("outfile")
    pd.set_defaults(func=cmd_decrypt)

    sub.add_parser("demo", help="run a self-contained demo").set_defaults(func=cmd_demo)
    return p

if __name__ == "__main__":
    # No args -> run the demo so `python vault.py` is always instructive.
    if len(sys.argv) == 1:
        cmd_demo(None)
    else:
        args = build_parser().parse_args()
        args.func(args)
