# 04 · Asymmetric (Public-Key) Encryption 🔑🔓

> **Goal:** send a secret to someone you've *never met and share no password with* —
> the breakthrough that makes the modern internet possible.

Run it:
```bash
python asymmetric.py
```

---

## The big idea: a *pair* of keys

Instead of one shared secret, each person generates a **key pair**:

```
   ┌──────────────────────────┐        ┌──────────────────────────┐
   │      PUBLIC KEY          │        │      PRIVATE KEY         │
   │  📢 share with everyone  │        │  🤫 never leaves your    │
   │  publish it, email it,   │        │  device, tell no one     │
   │  put it on your websit   │        │                          │
   └──────────────────────────┘        └──────────────────────────┘
              ▲                                      ▲
              └──────────── mathematically linked ───┘
              (public is derived from private, but you
               CANNOT go backwards to recover private)
```

The magic property:

```
   🔒 Encrypt with the PUBLIC key   ──▶   🔓 ONLY the PRIVATE key can decrypt
```

It's a **one-way lock**. Anyone can snap the padlock shut (public key); only the person
with the private key can open it.

---

## The mailbox analogy 📬

```
   A public mailbox slot:  anyone can DROP a letter in  (encrypt w/ public key)
   The mailbox lock:       only YOU have the key to OPEN it (decrypt w/ private key)
```

Everyone can send *you* secrets using your public slot, but only *you* can read them.

---

## How Alice sends Bob a secret

```
   Setup: Bob publishes his PUBLIC key. Alice grabs it. They never met.

   ALICE                                                    BOB
   ─────                                                    ───
   message "vault code 4815"
        │
        │ encrypt with BOB'S PUBLIC key 🔒
        ▼
   ciphertext  ───────────────────────────────────────▶  ciphertext
                        (travels over the open,               │
                         eavesdropped internet)               │ decrypt with
                                                              │ BOB'S PRIVATE key 🔓
                                                              ▼
                                                          "vault code 4815"

   👀 Eve sees the ciphertext AND Bob's public key — and STILL can't read it,
      because the public key only locks, it can't unlock.
```

This **solves the key-distribution problem** from Project 02: no shared password ever
had to travel over the wire.

---

## The catch: RSA is slow and size-limited → *hybrid* encryption

RSA can only encrypt a *tiny* amount of data (~190 bytes for RSA-2048) and is
computationally heavy. So nobody RSA-encrypts a whole message. Instead, real systems
combine asymmetric + symmetric into **hybrid encryption**:

```
   ┌─────────────────────────── ALICE ────────────────────────────┐
   │  1. make a random AES key  K            (fast symmetric key) │
   │  2. AES-GCM encrypt the BIG message with K   → ciphertext    │
   │  3. RSA-encrypt just the SMALL key K with Bob's public key   │
   │       → encrypted_key                                        │
   └──────────────────────────────────────────────────────────────┘
                              │  send both parts
                              ▼
        ┌────────────────────────────────────────────────┐
        │  [ RSA-encrypted K ]  +  [ AES-encrypted msg ] │
        └────────────────────────────────────────────────┘
                              │
   ┌─────────────────────────── BOB ─────────────────────────────┐
   │  1. RSA-decrypt K with his private key                      │
   │  2. AES-decrypt the message with K                          │
   └─────────────────────────────────────────────────────────────┘
```

```
   Asymmetric = solves key sharing, but slow  ┐
                                              ├─▶  HYBRID = use each for what
   Symmetric  = fast for bulk data, but needs ┘     it's best at
                a shared key first
```

> 🎯 **This hybrid shape *is* the skeleton of end-to-end encryption.** You'll build it
> for real in [Project 07](../07-end-to-end-encryption/).

---

## ⚠️ The lurking problem: "is this REALLY Bob's key?"

Public-key encryption gives *confidentiality*, but how does Alice know the public key
she downloaded is *actually Bob's* and not an impostor's? An attacker in the middle
could hand her *his* key instead.

```
   Alice ──"give me Bob's key"──▶  😈 Eve  ──▶ Bob
              Eve hands back HER OWN key, reads everything, re-encrypts to Bob.
              (a "man-in-the-middle" attack)
```

Solving *authenticity* — proving a key/message really came from Bob — is the job of
**[digital signatures (Project 05)](../05-digital-signatures/)**.

---

## Key takeaways

- Asymmetric crypto uses a **public** key (share) + **private** key (secret).
- Encrypt with the public key → only the private key decrypts. One-way lock.
- It solves key distribution: no shared password needs to travel.
- RSA is slow/size-limited → real systems use **hybrid** (RSA wraps an AES key).
- It does *not* by itself prove *who* a key belongs to → that needs signatures.

**Next up → [05 · Digital Signatures](../05-digital-signatures/)** — the same key pairs,
used *backwards*, to prove authorship.
