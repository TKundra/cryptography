# 🔐 Learn Cryptography by Building — from Hashing to End-to-End Encryption

A hands-on, progressive curriculum. Each folder is a **small, runnable Python project**
that teaches ONE cryptographic building block. By the end you will understand *exactly*
what happens when your messaging app says **"end-to-end encrypted."**

> **Philosophy:** You learn crypto by *seeing the bytes move*. Every script prints a
> narrated walkthrough so you can watch keys, ciphertext, and signatures being created.

> ⚠️ **Learning code, not production code.** These projects use real, modern, safe
> primitives from the `cryptography` library — but they're written for *clarity*, not
> for hardening. Rule #1 of crypto: **don't roll your own.** Use vetted libraries and
> protocols (TLS, Signal, libsodium) in real systems.

---

## 🗺️ The Learning Path

Read and run them **in order**. Each one assumes the concepts from the previous.

```
                          THE DEPENDENCY LADDER
                          (each rung needs the one below it)

   ┌───────────────────────────────────────────────────────────────┐
   │  07 · END-TO-END ENCRYPTION      ← the capstone: combines ALL │
   │        a real encrypted "chat" between Alice & Bob            │
   └───────────────────────────────────────────────────────────────┘
                                ▲
          ┌─────────────────────┼─────────────────────┐
          │                     │                     │
   ┌──────────────┐    ┌─────────────────┐   ┌──────────────────┐
   │ 06 · DIFFIE- │    │ 05 · DIGITAL    │   │ 04 · ASYMMETRIC  │
   │   HELLMAN    │    │   SIGNATURES    │   │   ENCRYPTION     │
   │ (shared key  │    │ (who sent it?   │   │ (public/private  │
   │  over wire)  │    │  was it changed)│   │  key pairs)      │
   └──────────────┘    └─────────────────┘   └──────────────────┘
          ▲                     ▲                     ▲
          └─────────────────────┼─────────────────────┘
                                │
                   ┌────────────┴─────────────┐
                   │ 03 · KEY DERIVATION      │
                   │  (password → strong key) │
                   └────────────┬─────────────┘
                                ▲
                   ┌────────────┴──────────────┐
                   │ 02 · SYMMETRIC ENCRYPTION │
                   │  (AES-GCM: hide the data) │
                   └────────────┬──────────────┘
                                ▲
                   ┌────────────┴──────────────┐
                   │ 01 · HASHING & INTEGRITY  │
                   │  (fingerprints & HMAC)    │
                   └───────────────────────────┘
```

| # | Project | You'll learn | Real-world use |
|---|---------|--------------|----------------|
| **01** | [Hashing & Integrity](01-hashing-and-integrity/) | SHA-256, avalanche effect, HMAC | File checksums, password storage, API auth |
| **02** | [Symmetric Encryption](02-symmetric-encryption/) | AES-GCM, keys, nonces, AEAD | Disk encryption, HTTPS payloads |
| **03** | [Key Derivation](03-key-derivation/) | PBKDF2, scrypt, salts | "Encrypt with a password", login systems |
| **04** | [Asymmetric Encryption](04-asymmetric-encryption/) | RSA, public/private keys | Sharing secrets without a shared password |
| **05** | [Digital Signatures](05-digital-signatures/) | Ed25519, sign/verify | Software updates, TLS certs, JWTs |
| **06** | [Diffie-Hellman](06-diffie-hellman/) | X25519 key exchange | Establishing keys over a public wire |
| **07** | [End-to-End Encryption](07-end-to-end-encryption/) | Hybrid crypto (all of the above) | Signal, WhatsApp, iMessage |

### Part 2 · Real-world & depth (how it's actually deployed, and how it breaks)

Projects 01–07 are the core. These five take you from "I understand the primitives"
to "I understand real systems" — trust, the actual web protocol, failure modes, and a
working tool.

```
   08 · RANDOMNESS ──────────▶ the hidden foundation under every key
             │
   09 · PKI & CERTIFICATES ──▶ "is this key REALLY Bob's?" (closes the 04/06 gap)
             │
   10 · TLS HANDSHAKE ───────▶ 09 + 06 + 05 + 03 + 02 = the https:// padlock
             │
   11 · ATTACKS & PITFALLS ──▶ watch it all break when used wrong (learn by breaking)
             │
   12 · ENCRYPTED FILE CLI ──▶ a real password-based encryption tool you can use
             │
   13 · CLI CREDENTIAL SECURITY ──▶ how az/aws/docker protect cached tokens (& how they leak)
```

| # | Project | You'll learn | Real-world use |
|---|---------|--------------|----------------|
| **08** | [Randomness & CSPRNG](08-randomness-and-csprng/) | PRNG vs CSPRNG, entropy, predictability | Every key/nonce/salt ever made |
| **09** | [PKI & Certificates](09-pki-and-certificates/) | X.509 certs, CAs, chain of trust | The HTTPS padlock, code signing |
| **10** | [TLS/HTTPS Handshake](10-tls-handshake/) | ClientHello→keys, ECDHE, CertVerify | Every `https://` connection |
| **11** | [Attacks & Pitfalls](11-attacks-and-pitfalls/) | Nonce reuse, ECB, malleability, timing | Why misuse — not math — breaks systems |
| **12** | [Encrypted File CLI](12-encrypted-file-cli/) | scrypt + AES-GCM, file format design | A real backup/secrets encryptor |
| **13** | [CLI Credential Security](13-cli-credential-security/) | token caches, OS keyrings, base64≠encryption, log leaks | How `az`/`aws`/`docker`/`gh` protect your tokens |

---

## 🧠 The Three Goals of Cryptography (the mental model)

Every technique here serves one of three goals. Keep this table in your head:

```
  GOAL              QUESTION IT ANSWERS            TOOL THAT PROVIDES IT
  ─────────────     ───────────────────────────    ─────────────────────
  CONFIDENTIALITY   "Can an eavesdropper read it?"  Encryption (02, 04)
  INTEGRITY         "Was it changed in transit?"    Hashing / MAC (01)
  AUTHENTICITY      "Who really sent this?"         Signatures (05)
```

**End-to-end encryption is not one algorithm — it's a recipe that blends all three.**

---

## ❓ What does "end-to-end" actually mean?

The "ends" are the two *devices* (yours and your friend's). "End-to-end" means the
message is encrypted on your device and only decrypted on theirs — **the server in the
middle only ever sees ciphertext.**

```
   NOT end-to-end (e.g. plain email):
   ┌───────┐   plaintext    ┌────────┐   plaintext   ┌───────┐
   │ Alice │ ─────────────▶ │ SERVER │ ────────────▶ │  Bob  │
   └───────┘                └────────┘               └───────┘
                             👀 server can read
                             everything

   End-to-end encrypted (e.g. Signal):
   ┌───────┐  🔒ciphertext  ┌────────┐  🔒ciphertext ┌───────┐
   │ Alice │ ─────────────▶ │ SERVER │ ────────────▶ │  Bob  │
   └───────┘                └────────┘               └───────┘
    🔑encrypts here          🙈 sees only            🔑decrypts here
                             scrambled bytes
```

---

## 🚀 Setup & How to Run

```bash
# 1. (optional but recommended) create a virtual environment
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

# 2. install the one dependency
pip install -r requirements.txt

# 3. run any project — they're standalone and self-narrating
python 01-hashing-and-integrity/hashing.py
python 02-symmetric-encryption/symmetric.py
python 03-key-derivation/kdf.py
python 04-asymmetric-encryption/asymmetric.py
python 05-digital-signatures/signatures.py
python 06-diffie-hellman/dh.py
python 07-end-to-end-encryption/e2ee_chat.py

# Part 2 — real-world & depth
python 08-randomness-and-csprng/randomness.py
python 09-pki-and-certificates/pki.py
python 10-tls-handshake/tls_handshake.py
python 11-attacks-and-pitfalls/attacks.py
python 12-encrypted-file-cli/vault.py demo      # or: encrypt/decrypt real files
python 13-cli-credential-security/cli_credentials.py
```

Every script runs a guided demo and prints what's happening step by step. Open the
`.py` file alongside its `README.md` and read them together.

---

## 📖 Mini-Glossary

| Term | Plain-English meaning |
|------|----------------------|
| **Plaintext** | The original readable message. |
| **Ciphertext** | The scrambled, unreadable output of encryption. |
| **Key** | The secret number that locks/unlocks the data. |
| **Symmetric** | Same key to encrypt *and* decrypt (one shared secret). |
| **Asymmetric** | A *pair* of keys: public (share it) + private (keep it). |
| **Nonce / IV** | A "number used once" that makes each encryption unique. |
| **Salt** | Random data added before hashing so identical inputs differ. |
| **Hash / digest** | A fixed-size fingerprint of any data. One-way. |
| **MAC / HMAC** | A hash keyed with a secret — proves integrity *and* authenticity. |
| **AEAD** | Authenticated Encryption — encrypts *and* detects tampering at once. |
| **KDF** | Key Derivation Function — turns a weak password into a strong key. |

---

## 🚀 Beyond this course (what's *not* covered — advanced/specialized)

These 12 projects cover the working foundation of applied cryptography. Cryptography is
huge, though — here's an honest map of what comes next, so you know the landscape:

```
   MESSAGING DEPTH   Double Ratchet + X3DH   → Signal's per-message key rotation
                                               (extends Project 07)
   THE MATH          number theory, RSA/ECC   → the *why* behind the primitives
                     from scratch, groups/fields
   PRIVACY TECH      zero-knowledge proofs    → prove a fact without revealing it
                     homomorphic encryption   → compute on data while it stays encrypted
                     secure multiparty (MPC)  → jointly compute without sharing inputs
   KEY MANAGEMENT    Shamir secret sharing    → split a key across N people
                     HSMs, key rotation
   THE FUTURE        post-quantum crypto      → Kyber/Dilithium: what replaces RSA/ECC
                     (Kyber, Dilithium)         when quantum computers arrive
   APPLIED           TOTP/2FA, blockchain,    → specific protocols built on these blocks
                     Tor/onion routing, JWTs
```

Everything above is *built from the blocks in this course* — you now have the vocabulary
and intuition to read any of it. Good starting points: the [Signal Protocol docs](https://signal.org/docs/),
the book *Serious Cryptography* (Aumasson), and the *Cryptopals* challenges (hands-on breaking).

---

Happy hacking — start with **[01 · Hashing & Integrity](01-hashing-and-integrity/)**. 🧩
