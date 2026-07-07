# 12 · Encrypted File CLI 🗄️ (a real tool)

> **Goal:** stop demoing and *build something you'd actually use* — a command-line vault
> that encrypts and decrypts files with a password, wiring together the safe patterns from
> the whole course.

Run the built-in demo (no files needed):
```bash
python vault.py demo
```

Use it for real:
```bash
python vault.py encrypt  secret.txt        secret.txt.vault
python vault.py decrypt  secret.txt.vault  recovered.txt
```
You'll be prompted for a password (it's never echoed or stored).

---

## What's inside — the whole course, applied

```
   password ──┐
              │  scrypt KDF + random salt        (Project 03 + 08)
   salt ──────┴──────────────▶  256-bit key
                                   │
   file ───────────────────────────┼──▶  AES-256-GCM + random nonce   (Project 02 + 08)
                                   │        │
   header (authenticated) ─────────┘        ▼
                                     ciphertext + auth tag   (integrity: Projects 01/11)
```

Nothing here is new — it's the *safe defaults* from earlier projects composed into a tool.

---

## The file format

Everything needed to decrypt (except the password) lives in one self-contained file:

```
   ┌─────────────┬───────────┬────────────┬─────────────────────────────────┐
   │ MAGIC "VLT1"│ SALT (16B)│ NONCE (12B)│  CIPHERTEXT + GCM AUTH TAG (…)  │
   │   4 bytes   │           │            │                                 │
   └─────────────┴───────────┴────────────┴─────────────────────────────────┘
     format id    for the KDF  for AES-GCM   the actual encrypted bytes
```

Two things people find surprising but are correct:

```
   ✅ The SALT and NONCE are stored IN THE CLEAR.
      They are not secret — they only need to be UNIQUE. You must keep them to
      decrypt later. Only the PASSWORD is secret.

   ✅ The header is fed to AES-GCM as "associated data", so it's authenticated too.
      Tamper with the magic/salt/nonce and decryption fails, just like tampering
      with the ciphertext.
```

---

## Why each choice is the safe one

| Choice | Why | From |
|--------|-----|------|
| **scrypt** (not plain SHA) | memory-hard → slow to brute-force the password | [03](../03-key-derivation/) |
| **random salt per file** | same password → different key each time; kills rainbow tables | [03](../03-key-derivation/)/[08](../08-randomness-and-csprng/) |
| **AES-256-GCM** (not ECB/CBC) | authenticated → detects wrong password & tampering | [02](../02-symmetric-encryption/) |
| **random nonce per encryption** | never reuse `(key, nonce)` | [02](../02-symmetric-encryption/)/[11](../11-attacks-and-pitfalls/) |
| **`getpass`** for the password | not echoed to screen, not saved in shell history | — |

---

## Watch it defend itself

The `demo` command proves the guarantees end-to-end:

```
   right password    →  file recovered exactly ✅
   wrong password    →  InvalidTag → refuses, no garbage output ✅
   one byte flipped  →  InvalidTag → tampering detected ✅
```

That "wrong password *and* tampering both raise the same clean error" behavior is the GCM
auth tag doing its job — the payoff of using **authenticated** encryption.

---

## Ideas to extend it (great practice)

- Encrypt to a **recipient's public key** instead of a password → hybrid encryption ([Project 04](../04-asymmetric-encryption/)).
- **Sign** the file so the recipient knows who encrypted it ([Project 05](../05-digital-signatures/)).
- Stream large files in chunks instead of reading the whole thing into memory.
- Add a `--armor` mode that base64-encodes the output for pasting into email.

---

## Key takeaways

- A practical tool is just **KDF + AEAD + good randomness**, composed carefully.
- Store salt/nonce in the clear (they're not secret); protect only the password.
- Authenticate the header (associated data) so *nothing* can be silently altered.
- Wrong password and tampering both fail closed — that's the AEAD guarantee.

---

## 🎓 That's the whole curriculum

You've gone from a single hash all the way to certificates, TLS, real attacks, and a
working encryption tool. Head back to the **[main README](../README.md)** for the full map
and pointers on where to go next (Double Ratchet, zero-knowledge proofs, post-quantum).
