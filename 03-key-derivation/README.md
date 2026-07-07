# 03 · Key Derivation Functions (KDFs) 🗝️

> **Goal:** bridge the gap between *human passwords* and *strong cryptographic keys* —
> safely and *slowly*.

Run it:
```bash
python kdf.py
```

---

## The problem

Project 02 needed a **32 random bytes** key. But humans can't remember
`7f3a9c...`, they remember `correct horse battery staple`. A password is:

```
   weak, low-entropy, variable-length     we need
   ┌──────────────────────────────┐        ┌─────────────────────────────┐
   │ "hunter2"                    │  ───▶  │ 32 uniform random-ish bytes │
   │ (guessable, short)           │        │ (a real AES key)            │
   └──────────────────────────────┘        └─────────────────────────────┘
```

A **KDF** does that conversion. Two ingredients make it safe.

---

## Ingredient 1: SALT (defeats precomputation)

A **salt** is random bytes mixed in with the password. It's stored in the clear next to
the result. Its job: make identical passwords produce *different* keys.

```
   WITHOUT salt:                        WITH a unique salt each:
   "password123" ─▶ hash: AAAA          "password123" + saltA ─▶ hash: 7c1f
   "password123" ─▶ hash: AAAA          "password123" + saltB ─▶ hash: 9e04
        ▲                                     ▲
   attacker precomputes a giant          every hash is unique, so the attacker
   "rainbow table" once, cracks          must attack each password from scratch;
   everyone at once                      rainbow tables are worthless
```

---

## Ingredient 2: WORK FACTOR (makes guessing expensive)

A KDF is **deliberately slow**. A normal hash is fast (billions/sec on a GPU) — terrible
for passwords, because attackers can guess just as fast. A KDF repeats the work many
times (or uses lots of memory) so each guess *costs* the attacker.

```
   Fast hash (SHA-256):     guesses/sec on a GPU  ≈  10,000,000,000   😱
   PBKDF2 @ 600k iters:     guesses/sec on a GPU  ≈  ~50,000          🙂
   scrypt / Argon2:         also eats GBs of RAM  →  even slower      😎

   Tuning target: a legitimate login should take ~0.1–0.5 seconds.
```

---

## The two things you use a KDF for

```
   A) ENCRYPT WITH A PASSWORD                B) STORE A LOGIN PASSWORD
   ──────────────────────────                ─────────────────────────
   password ─KDF(salt)─▶ key                 password ─KDF(salt)─▶ verifier
   key ─▶ AES-GCM (Project 02) ─▶ 🔒         store (salt, verifier) in DB
                                             login: re-derive & compare
   (used by password managers,               (used by every login system;
    encrypted zip/PDF, disk vaults)           NEVER store the raw password)
```

---

## PBKDF2 vs scrypt vs Argon2

```
   PBKDF2   ── CPU-hard only.  Simple, everywhere, FIPS-approved.
              Weakness: GPUs/ASICs parallelize it cheaply.

   scrypt   ── CPU + MEMORY-hard. Attacker also needs lots of RAM per guess,
              which is expensive to parallelize.

   Argon2id ── The modern winner (Password Hashing Competition, 2015).
              Memory-hard + tuned against both GPU and side-channel attacks.
              Prefer this for new systems (`argon2-cffi` library).
```

This project demos **PBKDF2** and **scrypt** because they ship inside the `cryptography`
library with no extra install. In production, reach for **Argon2id**.

---

## Verifying a login (constant-time!)

```
   SIGN-UP:   pw ─KDF(salt)─▶ stored;   save (salt, stored)
   LOGIN:     attempt ─KDF(salt)─▶ x;   compare_digest(x, stored)
                                        │
                                        └─ constant-time compare (no timing leak)
```

---

## Key takeaways

- A KDF turns a memorable password into a strong key — *slowly, on purpose*.
- **Salt** kills rainbow tables and makes equal passwords differ.
- **Work factor** (iterations / memory) sets how expensive each guess is.
- Prefer **Argon2id**; PBKDF2/scrypt are fine and built in.
- Never store raw passwords — store `(salt, KDF output)` and compare in constant time.

**Next up → [04 · Asymmetric Encryption](../04-asymmetric-encryption/)** — how do two
people share a secret when they've *never* met and have no common password?
