# 06 · Diffie-Hellman Key Exchange 🤝

> **Goal:** two people agree on a shared secret key *in full public view* — and the
> eavesdropper who hears every word still can't figure it out. This is one of the most
> beautiful results in all of computer science.

Run it:
```bash
python dh.py
```

---

## The seemingly impossible trick

Project 02 left us with the *key distribution problem*: symmetric encryption needs a
shared key, but how do you share it over a wire someone is watching?

Diffie-Hellman (DH) answers: **you don't send the key at all — both sides *derive* it.**

```
   Alice and Bob shout across a crowded room. Eve hears EVERYTHING.
   Yet at the end, Alice and Bob share a secret number Eve doesn't know.
```

---

## The paint-mixing analogy 🎨

The classic intuition. Mixing paint is easy; *un*-mixing it is practically impossible.

```
   PUBLIC (everyone, incl. Eve, sees this):  a common yellow  🟡

   ALICE                                             BOB
   ─────                                             ───
   secret: red   🔴                                  secret: blue  🔵
        │                                                 │
        │ mix with yellow                                 │ mix with yellow
        ▼                                                 ▼
   orange 🟠  ───────────  send over wire  ──────────▶  orange 🟠
   (Eve sees orange)                                  green 🟢  ◀── (Eve sees green)
        ▲                                                 │
        │ add own secret red 🔴                           │ add own secret blue 🔵
        ▼                                                 ▼
   yellow+blue+red  ═══  SAME MUDDY BROWN  ═══  yellow+red+blue
                         🟤 shared secret 🟤

   Eve has yellow, orange, and green — but NOT red or blue, so she can't make brown.
   Un-mixing paint (extracting the secret color) is the hard part she can't do.
```

The "paint" is real math (modular exponentiation, or point multiplication on an elliptic
curve). Mixing = easy. Un-mixing = the **discrete logarithm problem** = infeasible.

---

## The actual protocol

```
   ALICE                                                      BOB
   ─────                                                      ───
   generate key pair                                          generate key pair
   (a_priv, a_pub)                                            (b_priv, b_pub)
        │                                                          │
        │────────── send a_pub  (public, Eve sees it) ────────────▶│
        │◀───────── send b_pub  (public, Eve sees it) ─────────────│
        │                                                          │
        ▼                                                          ▼
   shared = a_priv ⊗ b_pub                              shared = b_priv ⊗ a_pub
        │                                                          │
        └───────────────► SAME shared secret ◄─────────────────────┘

   The math identity that makes it work:
        a_priv ⊗ b_pub   ==   b_priv ⊗ a_pub
   (each side mixes its OWN private half with the OTHER's public half)
```

Only the **public** keys ever travel. The shared secret is *computed*, never *sent*.

---

## Then: polish the secret into a real key (HKDF)

The raw DH output isn't uniformly random-looking, so we don't use it directly as an AES
key. We run it through **HKDF** (a KDF, like Project 03) to get a clean 32-byte key:

```
   raw DH shared secret  ──HKDF(SHA-256)──▶  32-byte AES-GCM key  ──▶  encrypt! (Project 02)
```

> We use **X25519** — Diffie-Hellman on the modern Curve25519. It's fast, safe, and the
> same primitive inside TLS 1.3 and Signal.

---

## Why Eve is stuck

```
   Eve has:  a_pub, b_pub  (both public keys she snooped)
   Eve needs:  a_priv  OR  b_priv  to finish the exchange
   Getting a private key from a public key = discrete log on curve25519 = infeasible.
   Combining two PUBLIC keys gives her nothing — the math needs a private half.
```

---

## ⚠️ The catch: DH alone doesn't stop an *active* attacker

Plain DH defeats a **passive** eavesdropper. But an **active** attacker who can intercept
*and replace* traffic mounts a **man-in-the-middle (MITM)** attack:

```
   Alice  ◀══ shares key K1 ══▶  😈 Eve  ◀══ shares key K2 ══▶  Bob

   Eve does a separate DH with each side, sitting in the middle, decrypting and
   re-encrypting every message. Alice and Bob think they're talking to each other.
```

The problem: Alice never verified that `b_pub` *really* came from Bob. The fix ties
back to **Project 05**:

```
   AUTHENTICATED key exchange  =  Diffie-Hellman  +  Digital Signatures
   (sign the public keys with a long-term identity key, or verify a
    "safety number" / fingerprint out-of-band, like Signal's QR code)
```

This is exactly why real protocols combine DH *and* signatures — and why the capstone
does too.

---

## Ephemeral keys → Forward Secrecy 🔮

If Alice and Bob make a *fresh* DH key pair for every session (ephemeral keys), then even
if an attacker later steals their long-term keys, they *still* can't decrypt old recorded
conversations — the ephemeral keys are long gone. This property is **forward secrecy**,
and it's a headline feature of Signal and TLS 1.3.

---

## Key takeaways

- Diffie-Hellman lets two parties **derive** a shared key without ever sending it.
- Security rests on the **discrete log problem** being infeasible.
- Run the raw shared secret through **HKDF** to get a usable AES key.
- DH stops *passive* snooping but needs **signatures** to stop *active* MITM.
- **Ephemeral** DH keys give **forward secrecy**.

**Next up → [07 · End-to-End Encryption](../07-end-to-end-encryption/)** — the capstone,
where every piece finally clicks together.
