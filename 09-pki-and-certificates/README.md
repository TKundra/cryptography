# 09 · PKI & Certificates 📜

> **Goal:** answer the question every earlier project quietly dodged — *"how do you know
> a public key really belongs to Bob (or to your bank), and not to an attacker?"*

Run it:
```bash
python pki.py
```

---

## The gap we've been ignoring

Projects 04–07 all start with *"Alice has Bob's public key."* But how did she get it
safely? If she just downloads a key labeled "Bob," a man-in-the-middle can substitute
their own:

```
   Alice: "send me Bob's public key"
                    │
                    ▼
              😈 Eve intercepts, sends HER key labeled "Bob"
                    │
                    ▼
   Alice encrypts to "Bob" → actually readable by Eve.   💥
```

Encryption and signatures are useless if you're using the *wrong key*. We need a way to
**trust that a key belongs to who it claims.** That's what PKI provides.

---

## A certificate = a signed statement about a key

A **certificate** is beautifully simple. It's just:

```
   ┌──────────────────────────────────────────────┐
   │  "This public key  🔑  belongs to  bank.com" │  ← the claim
   │                                              │
   │   ...signed by ✍️  a Certificate Authority   │  ← Project 05, applied to keys
   └──────────────────────────────────────────────┘
```

It's **Project 05 (digital signatures) turned on public keys themselves.** Instead of
signing a message, a trusted authority signs the statement "key K belongs to identity I."

An X.509 certificate (the format behind every `https://`) contains:

```
   Subject      : who the cert is for        (bank.example.com)
   Public key   : the key being vouched for  (🔑)
   Issuer       : who is vouching            (Demo Root CA)
   Validity     : not-before / not-after dates
   Serial number: unique id (for revocation)
   Signature    : the issuer's signature over ALL of the above ✍️
```

---

## The chain of trust

You can't personally verify every key on the internet. So trust is *delegated* down a
chain, starting from a small set of authorities your browser/OS already trusts:

```
   ┌───────────────┐   signs   ┌───────────────────┐   signs   ┌──────────────────┐
   │   ROOT CA     │ ────────▶ │  INTERMEDIATE CA  │ ────────▶ │ bank.example.com │
   │ self-signed;  │           │ (does daily       │           │ (the "leaf" cert │
   │ pre-installed │           │  issuing)         │           │ the server holds)│
   │ in your OS 🔒 │           │                   │           │                  │
   └───────────────┘           └───────────────────┘           └──────────────────┘
        ▲                                                              │
        └───────────── trust flows DOWN from the root ─────────────────┘

   Your browser ships with ~100–150 trusted ROOT certificates.
   Trust anything they (transitively) sign.
```

---

## What your browser does on every `https://` visit

```
   1. Server sends its certificate (+ any intermediates).
   2. Browser checks:  does each cert's signature verify against its issuer's key?
                       ────────────────────────────────────────────────────────
                       (uses the issuer's PUBLIC key to verify — Project 05)
   3. Browser checks:  does the chain end at a ROOT it already trusts?
   4. Browser checks:  is the cert still valid (dates), not revoked, right hostname?
   5. All pass ⇒ 🔒 padlock. Any fail ⇒ scary red warning.
```

The demo performs steps 2–3 with real X.509 certs: it builds a Root CA, issues a cert to
`bank.example.com`, and verifies the signature chains back to the trusted root.

---

## Why the impostor fails

```
   Eve makes a cert that SAYS "bank.example.com" ✅ (anyone can type a name)
        │
        │ but she must sign it with a CA's private key...
        ▼
   Option A: sign with HER OWN "CA"  → not in your trust store → REJECTED ❌
   Option B: forge the real CA's signature → needs the CA's private key → can't ❌
```

Naming yourself "bank.example.com" is free; getting a *trusted CA* to vouch for you is
the part an attacker can't fake.

---

## The trade-offs (know these names)

| Concept | What it is |
|---------|-----------|
| **Compromised CA** | Any trusted CA can vouch for *any* site → one bad CA is dangerous (DigiNotar, 2011). |
| **Revocation (CRL / OCSP)** | Cancelling a cert before it expires if its key is stolen. |
| **Let's Encrypt / ACME** | Free, automated certificate issuance — why HTTPS is now universal. |
| **Certificate Transparency** | Public append-only logs so mis-issued certs get caught. |
| **Web of Trust (PGP/GPG)** | The *decentralized* alternative: people sign each other's keys directly, no central CAs. |

---

## Two models of trust, side by side

```
   HIERARCHICAL (PKI / the web)          WEB OF TRUST (PGP / GPG)
   ───────────────────────────          ─────────────────────────
   trust a few root CAs;                 no authorities; you sign
   they vouch for everyone               friends' keys, they sign theirs
        Root                                 Alice ✍️ Bob ✍️ Carol
       /    \                                   ╲    │    ╱
     CA      CA                                  trust emerges from
    / \     / \                                  the mesh of signatures
  site site site                        (used by Signal's "safety numbers" in spirit)
```

---

## Key takeaways

- A **certificate** = "this key belongs to this identity," **signed** by a trusted party.
- PKI closes the gap left by Projects 04–07: it lets you *trust* a public key.
- Trust flows down a **chain** from pre-installed **root CAs**.
- Verifying a chain is just repeated **signature checks** (Project 05) + "is the root trusted?"
- The alternative decentralized model is the **web of trust**.

**Next up → [10 · TLS/HTTPS Handshake](../10-tls-handshake/)** — watch certificates,
Diffie-Hellman, and AES-GCM combine into the actual protocol behind the padlock.
