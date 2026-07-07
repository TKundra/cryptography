# 02 · Symmetric Encryption (AES-GCM) 🔒

> **Goal:** actually *hide* data. One shared secret key both locks and unlocks it.

Run it:
```bash
python symmetric.py
```

---

## The idea: one key, both directions

**Symmetric** = the *same* key encrypts and decrypts. Like a physical door: the one key
locks it and unlocks it.

```
                 🔑 SAME KEY 🔑
                 ┌──────────┐
   plaintext ───▶│ ENCRYPT  │───▶ ciphertext ───▶│ DECRYPT  │───▶ plaintext
   "hello"       └──────────┘     "9f3a...c1"    └──────────┘      "hello"
                      ▲                                ▲
                      └──────────── key ───────────────┘
```

This is the *workhorse* of cryptography — it's fast and protects the bulk of data
everywhere: your encrypted disk, the payload inside HTTPS, your password manager's vault.

---

## The recipe: KEY + NONCE + PLAINTEXT → CIPHERTEXT

```
   ┌─────────┐   ┌─────────┐   ┌──────────────┐
   │  KEY    │   │  NONCE  │   │  PLAINTEXT   │
   │ 32 bytes│   │ 12 bytes│   │  "any data"  │
   │ SECRET  │   │ unique  │   │              │
   └────┬────┘   └────┬────┘   └──────┬───────┘
        └─────────────┼───────────────┘
                      ▼
              ┌───────────────┐
              │  AES-256-GCM  │
              └───────┬───────┘
                      ▼
        ┌────────────────────────────────┐
        │  CIPHERTEXT  +  AUTH TAG (16B) │
        └────────────────────────────────┘
```

- **Key (32 bytes / 256 bits):** the actual secret. Anyone with it can decrypt.
- **Nonce (12 bytes):** "Number used ONCE." Public, but must be *unique per message*.
  It makes encrypting the same plaintext twice produce *different* ciphertext.
- **Auth tag (16 bytes):** a built-in integrity check (like Project 01's HMAC).

---

## Why "GCM"? — AEAD = encryption + tamper detection in one

AES comes in "modes." We use **GCM**, an **AEAD** mode (Authenticated Encryption with
Associated Data). It does two jobs at once:

```
   ┌──────────────────────────────────────────────────────────────┐
   │  AEAD (AES-GCM)                                              │
   │                                                              │
   │   1. CONFIDENTIALITY  → data is scrambled (can't be read)    │
   │   2. INTEGRITY/AUTH   → any tampering makes decryption FAIL  │
   └──────────────────────────────────────────────────────────────┘
```

So if an attacker flips even **one bit** of the ciphertext, `decrypt()` throws an error
instead of returning garbage. A non-authenticated mode (like raw AES-CBC) would happily
hand you corrupted plaintext — a classic real-world vulnerability. **Always use AEAD.**

```
   Attacker flips 1 bit ──▶ ciphertext' ──▶ DECRYPT ──▶ ❌ InvalidTag (rejected)
```

---

## Associated Data (the "AD" in AEAD)

Sometimes you want part of a message *visible* (e.g. a routing header saying "to: Bob")
but still *protected from tampering*. Associated Data is authenticated but **not**
encrypted:

```
   ┌───────────────── message on the wire ──────────────────┐
   │  HEADER "to:bob"  (visible, authenticated)             │
   │  CIPHERTEXT       (hidden, authenticated)              │
   │  TAG              (guards BOTH of the above)           │
   └────────────────────────────────────────────────────────┘
   Swap "to:bob" → "to:attacker" and decryption fails. ✅
```

---

## ⚠️ The one rule you must never break: nonce reuse

```
   Same KEY + same NONCE, twice  ==  💥 CATASTROPHE
```

Reusing a `(key, nonce)` pair in GCM can leak your data and even let attackers *forge*
messages. Always generate a fresh random nonce (`os.urandom(12)`) per message, or use a
counter you guarantee never repeats.

---

## The problem this leaves open 🕳️

Symmetric crypto is great — *once both sides share the key*. But:

```
   Alice ──── "psst, the key is 7Fa9..." ────▶ Bob
                       👀
                    Eavesdropper on the wire also gets the key!
```

**How do two strangers agree on a secret key over a channel someone is watching?**
That's the *key distribution problem*, and it's what the next several projects solve:
- **[03 · Key Derivation](../03-key-derivation/)** — build a key from a password.
- **[04 · Asymmetric](../04-asymmetric-encryption/)** — use *key pairs* so no shared secret is needed.
- **[06 · Diffie-Hellman](../06-diffie-hellman/)** — derive a shared key *in public*.

---

## Key takeaways

- Symmetric encryption = one shared key, fast, protects bulk data.
- Always use an **AEAD** mode (AES-GCM) → get confidentiality *and* tamper detection.
- Nonce must be unique per message; the key must stay secret.
- The open question — *how to share the key* — drives the rest of the course.
