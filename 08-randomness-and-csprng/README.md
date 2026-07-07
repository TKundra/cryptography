# 08 · Randomness & CSPRNG 🎲

> **Goal:** understand the invisible foundation under *every* project so far. A key is
> only as unguessable as the randomness that made it.

Run it:
```bash
python randomness.py
```

---

## Why this is the hidden foundation

Look back at everything you built:

```
   AES key      = random bytes   (Project 02)
   nonce / IV   = random bytes   (Project 02)
   salt         = random bytes   (Project 03)
   RSA/EC keys  = derived from random numbers  (Projects 04–06)
   ephemeral DH = random bytes   (Project 06)
```

**If the "random" is predictable, the attacker skips all the math and just guesses the
key directly.** No cipher can save you from bad randomness.

---

## Two kinds of "random" — don't confuse them

```
   ┌──────────────────────────────┐     ┌─────────────────────────────────────┐
   │  PRNG  (`random` module)     │     │  CSPRNG (`secrets`, os.urandom)     │
   │  Mersenne Twister            │     │  OS entropy pool + getrandom()      │
   ├──────────────────────────────┤     ├─────────────────────────────────────┤
   │  fast, uniform, repeatable   │     │  fast enough, uniform, UNpredictable│
   │  seed ⇒ full sequence known  │     │  no usable seed; can't be replayed  │
   │  ✅ games, simulations, tests│     │  ✅ keys, nonces, salts, tokens     │
   │  ❌ ANYTHING security        │     │                                     │
   └──────────────────────────────┘     └─────────────────────────────────────┘
```

The killer difference:

```
   PRNG:   see enough output  ─▶  reconstruct internal state ─▶ predict all future output
   CSPRNG: see ALL past output ─▶  still cannot predict the next bit
```

---

## The predictability trap (what the demo breaks)

A `random`-based token *looks* random but is fully determined by its seed:

```
   seed = 42 ─▶ random ─▶ "a3f0c9..."      ┐
                                           ├─ same seed, same token, every time
   seed = 42 ─▶ random ─▶ "a3f0c9..."      ┘

   Attacker who guesses the seed (often the start time!) regenerates YOUR token:
      for guess in plausible_seeds:  if regen(guess) == token:  💥 forged
```

`secrets.token_hex(8)` has **no seed to guess** — it's drawn fresh from the OS CSPRNG,
so the attacker faces 2⁶⁴ possibilities with no shortcut.

---

## Where secure randomness comes from (entropy)

```
   keystroke timing ┐
   mouse jitter     ├─▶ ┌───────────────┐   ┌─────────┐   os.urandom()
   disk/net IRQs    ├─▶ │  entropy pool │─▶ │ CSPRNG  │─▶ secrets.token_bytes()
   hardware RNG     ┘   └───────────────┘   └─────────┘   → your keys
   (RDRAND)
```

The OS harvests unpredictable physical noise, mixes it, and uses it to seed a CSPRNG
(exposed as `getrandom()` / `/dev/urandom`). The `cryptography` library and Python's
`secrets` both pull from here.

---

## Real disasters caused by bad randomness

| Incident | What went wrong |
|----------|-----------------|
| **Debian OpenSSL (2008)** | A code change gutted the entropy → only ~32k possible keys for *two years*. |
| **Sony PS3 (2010)** | Reused a value that must be unique-random → leaked the master signing key. |
| **Android Bitcoin wallets (2013)** | Weak `SecureRandom` → reused signature nonces → stolen coins. |
| **Netscape SSL (1995)** | Seeded the RNG with time + PID → keys brute-forced in seconds. |

Notice the pattern: the *cipher* was fine every time. The *randomness* wasn't.

---

## The rules

```
   ✅ DO    use `secrets` / `os.urandom()` for keys, nonces, salts, tokens.
   ✅ DO    let crypto libraries generate keys (they use the CSPRNG for you).
   ❌ DON'T use `random`, time, PID, or counters as a source of secrets.
   ❌ DON'T seed a crypto RNG yourself — that only makes it predictable.
   ❌ DON'T reuse a value meant to be unique-random (nonce reuse → Project 11).
```

---

## Key takeaways

- Randomness is the silent foundation under every key you generate.
- `random` is predictable; **`secrets` / `os.urandom()` is a CSPRNG** — use those.
- A CSPRNG stays unpredictable even after an attacker sees lots of its output.
- Most real-world crypto breaks target *randomness*, not the algorithms.

**Next up → [09 · PKI & Certificates](../09-pki-and-certificates/)** — we finally answer
the question every earlier project deferred: *how do you know a public key is really Bob's?*
