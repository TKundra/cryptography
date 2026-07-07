# 05 · Digital Signatures ✍️

> **Goal:** prove *who* wrote a message and that *nobody changed it* — the digital
> equivalent of a tamper-evident, unforgeable signature.

Run it:
```bash
python signatures.py
```

---

## Encryption hides; signatures *prove*

Project 04 answered *"can an eavesdropper read it?"* Signatures answer the other two of
the three security goals:

```
   AUTHENTICITY     "Did this REALLY come from Alice?"
   INTEGRITY        "Has even one bit changed since she made it?"
   NON-REPUDIATION  "Alice can't later deny she signed it."
```

---

## Same keys — used *backwards*

Signatures use the **same public/private key pairs** as Project 04, but flip which key
does what:

```
                        ENCRYPTION (Project 04)      SIGNATURES (this project)
                        ───────────────────────      ─────────────────────────
   lock / create   →    recipient's PUBLIC key        sender's PRIVATE key
   unlock / check  →    recipient's PRIVATE key       sender's PUBLIC key
```

The intuition:

```
   Only Alice has her PRIVATE key  ─▶  only Alice can CREATE a valid signature.
   Everyone has Alice's PUBLIC key ─▶  anyone can VERIFY it's really hers.
```

Signing is the mirror image of encryption. It's like a wax seal only Alice's ring can
stamp, but everyone can recognize.

---

## The flow

```
   ALICE (has private key 🔑)                    BOB (has Alice's public key 📢)
   ──────────────────────────                    ──────────────────────────────
   message
      │
      │ sign with Alice's PRIVATE key ✍️
      ▼
   signature
      │
      └──── send (message, signature) ─────────▶  verify(message, signature,
                                                          Alice's PUBLIC key)
                                                          │
                                                   ┌──────┴───────┐
                                                   ▼              ▼
                                                 VALID ✅       INVALID ❌
                                            from Alice &      forged, or the
                                            unmodified        message was changed
```

---

## What breaks a signature (that's the point)

```
   ✅ correct message + Alice's real signature + Alice's public key  → VALID
   ❌ message changed by ONE byte  (old signature no longer matches)  → INVALID
   ❌ signed by an impostor's key  (won't verify vs Alice's public)   → INVALID
```

Because verification fails on *any* tampering or impersonation, a valid signature is
strong proof of both authorship and integrity.

---

## Under the hood: "hash-then-sign"

Signing doesn't crunch a whole gigabyte file directly. It signs the *hash* (Project 01!):

```
   ┌───────────┐   SHA-x    ┌──────────┐   sign w/ private key   ┌───────────┐
   │  message  │ ─────────▶ │  digest  │ ──────────────────────▶ │ signature │
   │ (any size)│            │ (32 B)   │                         │           │
   └───────────┘            └──────────┘                         └───────────┘

   Verify: hash the received message the same way, check it against the signature.
```

This is why the **avalanche effect** matters: change one byte → different digest →
signature no longer matches → tampering is caught. It's also why signing is fast
regardless of message size.

> We use **Ed25519** — a modern elliptic-curve scheme that's fast, produces tiny 64-byte
> signatures, and is designed to be hard to misuse. (RSA can also sign; Ed25519 is the
> better default today.)

---

## Where you meet signatures every day

| Use case | What the signature proves |
|----------|---------------------------|
| HTTPS / TLS certificates | This website's key was vouched for by a trusted authority |
| Software / OS updates | The update really came from the vendor, unmodified |
| `git commit -S` / signed tags | This commit was authored by the claimed developer |
| JWTs (login tokens) | The token was issued by your server, not forged |
| Cryptocurrency transactions | Only the coin's owner authorized the transfer |

---

## Signatures + encryption together

A real secure message is usually **both signed and encrypted**:

```
   Alice:  SIGN with her private key   (proves it's from Alice)
        +  ENCRYPT with Bob's public   (only Bob can read it)
   Bob:    DECRYPT with his private, then VERIFY with Alice's public
```

That combination — confidentiality *and* authenticity — is exactly what the capstone
builds.

---

## Key takeaways

- Signatures give **authenticity + integrity + non-repudiation** (not secrecy).
- Sign with the **private** key; verify with the **public** key (opposite of encryption).
- Internally it's **hash-then-sign**, so any change invalidates the signature.
- Ed25519 is the modern, safe default.

**Next up → [06 · Diffie-Hellman](../06-diffie-hellman/)** — two people build a shared
secret key *in full public view*, and the eavesdropper still can't compute it.
