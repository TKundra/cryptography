# 11 · Attacks & Pitfalls 💣 (learn by breaking)

> **Goal:** you don't truly *trust* cryptography until you've watched it shatter. Every
> break here comes from **misusing a correct primitive** — the algorithms are fine, the
> wiring isn't. These are real bug classes that have sunk real systems.

Run it:
```bash
python attacks.py
```

> ⚠️ These are demonstrations of what **NOT** to do. The "fix" line under each one points
> you back to the safe pattern from earlier projects.

---

## The theme: the math is rarely the weak point

```
   Attackers almost never "break AES." They break:
      ── how you generated the key      (Project 08)
      ── how you used the nonce/IV       (this project)
      ── whether you authenticated       (this project)
      ── how you compared secrets        (this project)
      ── the protocol around the cipher  (padding oracles, downgrades)
```

---

## 1. Nonce reuse → the "two-time pad" 🔁

A stream cipher turns `(key, nonce)` into a **keystream**, then `ciphertext = plaintext ⊕ keystream`. Reuse the same `(key, nonce)` for two messages and the keystream is identical — so it *cancels out* when you XOR the ciphertexts:

```
   c1 = p1 ⊕ KS
   c2 = p2 ⊕ KS
   ─────────────────────────
   c1 ⊕ c2 = p1 ⊕ p2      ← the key/keystream is GONE

   Know or guess p1  ⇒  p2 = (c1 ⊕ c2) ⊕ p1     💥 plaintext recovered, no key
```

The demo recovers a full message with **no key at all**. This is exactly the class of bug
behind the WEP Wi-Fi break and many CTF challenges.
**Fix:** fresh random nonce per message ([Project 02](../02-symmetric-encryption/) / [08](../08-randomness-and-csprng/)).

---

## 2. ECB mode → patterns leak through 🐧

**ECB** encrypts each 16-byte block *independently*, so **identical plaintext blocks
produce identical ciphertext blocks**:

```
   plaintext:  [ YELLOW SUBMARINE ][ YELLOW SUBMARINE ][ different_block! ]
                       │                    │                   │
   ECB:                ▼                    ▼                   ▼
   ciphertext: [ 3b2e1a2c... ]     [ 3b2e1a2c... ]      [ dadc6f66... ]
                       └──── IDENTICAL ────┘   💥 structure leaks
```

The famous demonstration: encrypt an image of a penguin with ECB and you can *still see
the penguin*. **Fix:** never use ECB — use an AEAD mode like AES-GCM ([Project 02](../02-symmetric-encryption/)).

---

## 3. Malleability → editing data you can't even read ✂️

Encryption ≠ integrity. Without a MAC/auth tag, a stream cipher is **malleable**: flipping
ciphertext bit *i* flips plaintext bit *i*. An attacker who knows the *format* can make
targeted edits blind:

```
   ciphertext of "amount=0000100;to=bob"     (attacker can't read it)
        │  attacker XORs the bytes for "0000100" with ("0000100" ⊕ "9999100")
        ▼
   decrypts to "amount=9999100;to=bob"        💥 amount changed, no key needed
```

The demo then runs the **same tamper against AES-GCM** → `InvalidTag`, rejected. That's
the whole reason AEAD exists.
**Fix:** always use **authenticated** encryption ([Project 01](../01-hashing-and-integrity/) HMAC / [02](../02-symmetric-encryption/) GCM).

---

## 4. Timing side-channel → leaking a secret through the clock ⏱️

A comparison that **exits early** on the first mismatched byte takes *longer* the more
leading bytes are correct. That timing difference is an oracle: guess a secret one byte at
a time by watching which guess takes longest.

```
   guess "A......"  → mismatch at byte 0 → fast     (0 bytes matched)
   guess "3......"  → mismatch at byte 1 → slower   (1 byte matched)  ← byte 0 is '3'!
   ...repeat per position...                        → whole secret recovered 💥
```

The demo recovers an 8-byte tag byte-by-byte using only the "how far did it get" signal.
**Fix:** constant-time comparison — `hmac.compare_digest` always checks *every* byte,
leaking nothing ([Project 01](../01-hashing-and-integrity/)).

---

## 5. A field guide to other classic pitfalls

Know these by name — you'll meet them in security write-ups:

```
   PADDING ORACLE    Decryption that distinguishes "bad padding" from "bad MAC"
                     lets an attacker decrypt CBC ciphertext byte-by-byte. → use AEAD.

   DOWNGRADE ATTACK  Force the connection onto old/weak algorithms (SSLv2, export
                     ciphers, MD5). → disable legacy, enforce minimum versions.

   TEXTBOOK RSA      RSA with no OAEP padding is deterministic & malleable. → Project 04.

   MAC ORDERING      "MAC-then-encrypt" has sharp edges. → prefer encrypt-then-MAC, or AEAD.

   WEAK KDF PARAMS   Too few PBKDF2 iterations → passwords crack fast. → Project 03.

   HARDCODED KEY/IV  A static key or IV committed in source defeats everything.

   ROLL-YOUR-OWN     The #1 pitfall: home-made crypto. → use vetted libs & protocols.
```

---

## The meta-lesson

```
   ┌────────────────────────────────────────────────────────────────┐
   │  Strong primitives + wrong usage = broken system.              │
   │  This is why we lean on AEAD, CSPRNGs, constant-time compares, │
   │  and established protocols instead of assembling our own.      │
   └────────────────────────────────────────────────────────────────┘
```

---

## Key takeaways

- **Nonce reuse** in stream ciphers → recover plaintext with no key.
- **ECB** leaks plaintext structure → never use it; use AEAD.
- **No authentication** → ciphertext is malleable; attackers edit blind.
- **Non-constant-time comparison** → secrets leak through timing.
- Most breaks are *misuse*, not broken math — which is why the safe patterns matter.

**Next up → [12 · Encrypted File CLI](../12-encrypted-file-cli/)** — put it all together
into a real, safe tool you can actually use.
