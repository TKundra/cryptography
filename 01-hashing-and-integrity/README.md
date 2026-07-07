# 01 · Hashing & Integrity 🧬

> **Goal of this project:** understand the *fingerprint* of the crypto world — the
> **hash** — and how a keyed hash (**HMAC**) proves data wasn't tampered with.

Run it:
```bash
python hashing.py
```

---

## What is a hash?

A **hash function** (like SHA-256) takes *any* input and produces a fixed-size
"fingerprint" called a **digest**. Think of it like a meat grinder: easy to put a cow
in, impossible to get the cow back out.

```
   ANY input, any size                    fixed-size digest (256 bits)
   ┌────────────────────────┐   SHA-256   ┌────────────────────────────────┐
   │ "Attack at dawn"       │  ────────▶  │ 7d3e...a91f  (64 hex chars)    │
   ├────────────────────────┤             ├────────────────────────────────┤
   │ a 4 GB movie file      │  ────────▶  │ 0b2c...5e88  (still 64 chars)  │
   └────────────────────────┘             └────────────────────────────────┘
```

### The three properties that make it useful

```
  1. DETERMINISTIC   same input  ────────▶ same digest, every single time
  2. AVALANCHE       "dawn"→"dusk" ──────▶ ~50% of the output bits flip
  3. ONE-WAY         digest ──✗──▶ input  (cannot be reversed)
```

The **avalanche effect** is the magic: change *one bit* of input and the entire output
looks random and unrelated. That's how a hash can detect *any* change, however tiny.

---

## Hashing ≠ Encryption ⚠️

A super common beginner confusion:

```
  ENCRYPTION            reversible WITH a key    plaintext ⇄ ciphertext
  HASHING               one-way, NO key          data  →  digest  (no way back)
```

You hash to *verify*; you encrypt to *hide*. This project is about verifying.

---

## Integrity: "was this changed?"

When you download an ISO, the site publishes its SHA-256. You hash your copy and
compare. If even one byte was corrupted or swapped by an attacker, the hashes differ.

```
   Publisher                                   You
   ─────────                                   ───
   file  ──hash──▶  abc123  ──(published)──▶   compare  ✅ match  → trust
                                               your file ──hash──▶ def456 ❌ → reject
```

**But** a plain hash alone has a gap: if an attacker can replace *both* the file and
the published hash, you'd never know. That's where a *secret key* comes in.

---

## HMAC: integrity **+** authenticity

An **HMAC** is a hash combined with a secret key that only the real sender and receiver
know. Now the fingerprint can't be forged by an outsider.

```
   Alice (knows key 🔑)                         Bob (knows key 🔑)
   ───────────────────                          ─────────────────
   message + 🔑  ──HMAC──▶  tag                 message + 🔑  ──HMAC──▶  tag'
                            │                                            │
                            └──── send (message, tag) ───▶  compare tag == tag' ?
                                                            ✅ untampered AND from Alice
                                                            ❌ someone without the key touched it
```

- **Plain hash** → anyone can recompute it → proves *integrity* only.
- **HMAC** → needs the secret key → proves *integrity* **and** *authenticity*.

> 🔒 We compare tags with `hmac.compare_digest`, not `==`, to avoid **timing attacks**
> (where an attacker measures how long the comparison takes to guess the tag byte by byte).

---

## Where you meet this in real life

| Use case | What's happening |
|----------|-----------------|
| `sha256sum ubuntu.iso` | Integrity check of a download |
| Git commit IDs | Each commit is a SHA-1/SHA-256 of its contents |
| API request signing (AWS, webhooks) | HMAC proves the request is authentic |
| Password storage | A *salted, slow* hash (see [Project 03](../03-key-derivation/)) |

---

## Key takeaways

- A hash is a one-way, fixed-size, deterministic fingerprint.
- The avalanche effect makes hashes detect *any* change.
- Hashing hides *nothing* — it's for verifying, not for secrecy.
- HMAC adds a secret key so the fingerprint proves *who* made it.

**Next up → [02 · Symmetric Encryption](../02-symmetric-encryption/)** — now we actually
*hide* the data.
