# 07 · End-to-End Encryption 🎉 (the capstone)

> **Goal:** assemble *every* previous project into real end-to-end encryption — the same
> recipe behind Signal, WhatsApp, and iMessage. Alice and Bob chat through an **untrusted
> server** that can read *nothing*.

Run it:
```bash
python e2ee_chat.py
```

---

## E2EE is a *recipe*, not one algorithm

The single biggest takeaway of this whole course: "end-to-end encryption" isn't one
magic function. It's a careful **combination** of the building blocks you already built.

```
   ┌─────────────────────────────────────────────────────────────────────────┐
   │                     END-TO-END ENCRYPTION                               │
   ├─────────────────────────────────────────────────────────────────────────┤
   │  Project 06 · X25519 Diffie-Hellman   → agree on a secret over the wire │
   │  Project 05 · Ed25519 signatures      → prove whose key it is (no MITM) │
   │  Project 03 · HKDF                     → shared secret → clean AES key  │
   │  Project 02 · AES-256-GCM              → encrypt each message           │
   │  Project 01 · hashing / GCM auth tag   → detect any tampering           │
   └─────────────────────────────────────────────────────────────────────────┘
```

---

## The cast

```
   Alice 👩   ── the sender's device (one "end")
   Bob   👨   ── the receiver's device (the other "end")
   Server 🖥️  ── UNTRUSTED relay. Stores & forwards blobs. Has no keys.
   Eve   😈   ── attacker: can read the wire (passive) AND tamper/inject (active)
```

The "ends" are Alice's and Bob's *devices*. Encryption happens on Alice's device,
decryption only on Bob's. Everything in between — including the company's own server —
sees only ciphertext.

---

## Phase 1 — the authenticated handshake

Before any message, Alice and Bob establish a shared **session key**. They combine
Diffie-Hellman (to agree on the secret) with signatures (to prove who they're talking to).

```
   ALICE 👩                          SERVER 🖥️                          BOB 👨
   ────────                          ─────────                          ──────
   long-term identity key (Ed25519, stable)      long-term identity key (Ed25519)
   ephemeral DH key (X25519, fresh)              ephemeral DH key (X25519, fresh)
         │                                                    │
         │ SIGN own ephemeral pubkey                          │ SIGN own ephemeral pubkey
         │ with identity key ✍️                               │ with identity key ✍️
         │                                                    │
         │  {eph_pub_A, sig_A} ─────▶ relay ─────────────────▶│
         │◀───────────────────────── relay ◀──── {eph_pub_B, sig_B}
         │                                                    │
         ▼ VERIFY sig_B vs Bob's                              ▼ VERIFY sig_A vs Alice's
           identity key ✅                                       identity key ✅
           (Eve can't forge it → no MITM)                        (no MITM)
         │                                                    │
         ▼ DH: a_eph_priv ⊗ eph_pub_B                         ▼ DH: b_eph_priv ⊗ eph_pub_A
         │            ╲                                       ╱
         ▼             ╲  same shared secret both sides      ╱
       HKDF ────────────►  🔑 SESSION KEY 🔑  ◀────────────── HKDF
                       (identical on both ends, never transmitted)
```

**Why sign the DH keys?** Plain Diffie-Hellman (Project 06) is vulnerable to a
man-in-the-middle who swaps in his own key. Signing each ephemeral key with a long-term
identity key lets the other side verify it's genuine — turning it into an *authenticated*
key exchange. This is the crucial fix.

---

## Phase 2 — encrypted messaging

Once both share the session key, every message is just AES-GCM (Project 02):

```
   ALICE 👩                        SERVER 🖥️                         BOB 👨
   plaintext "my PIN is 4815"
        │
        │ AES-256-GCM encrypt
        │ with session key + fresh nonce 🔒
        ▼
   ┌──────────────────────────┐
   │ Envelope                 │
   │  sender: "Alice"         │   relay opaque bytes   ┌──────────────────────────┐
   │  nonce:  9f3c..          │ ─────────────────────▶ │  server stores GIBBERISH │
   │  ciphertext: 7a1e..(+tag)│                        │  can read NOTHING        │
   └──────────────────────────┘                        └──────────────────────────┘
        │                                                          │
        └────────────────────── relay ────────────────────────────▶│
                                                                   ▼ AES-GCM decrypt
                                                                     with session key 🔓
                                                                   "my PIN is 4815"
```

---

## Phase 3 — what the attackers actually get

The demo proves all three defenses concretely:

```
   (a) PASSIVE eavesdropper / the server
       sees:  from Alice: 7a1e9c4f...   ← ciphertext only, unreadable ✅

   (b) ACTIVE tamperer flips one ciphertext bit
       Bob's decrypt → InvalidTag → message REJECTED ✅
       (the GCM auth tag = Project 01/02 integrity)

   (c) MAN-IN-THE-MIDDLE injects his own key in the handshake
       Bob verifies the signature against Alice's REAL identity key → INVALID → abort ✅
       (Ed25519 signatures = Project 05 authenticity)
```

---

## How the three goals map to the three tools

```
   GOAL             HOW THIS PROJECT ACHIEVES IT              FROM
   ───────────────  ────────────────────────────────────────  ──────────
   CONFIDENTIALITY  AES-256-GCM encrypts every message         Project 02
   INTEGRITY        GCM auth tag rejects any tampering         Project 01/02
   AUTHENTICITY     Ed25519 signatures over the DH keys        Project 05
   + key agreement  X25519 Diffie-Hellman (secret never sent)  Project 06
   + key quality    HKDF turns raw secret into an AES key      Project 03
   + forward secrecy ephemeral DH keys, fresh per session      Project 06
```

---

## 🔮 Forward secrecy (the bonus superpower)

Because the DH keys are **ephemeral** (freshly generated per session and then discarded),
even if Eve later steals Alice's and Bob's long-term identity keys, she *still* can't
decrypt today's recorded conversation — the ephemeral keys that produced the session key
no longer exist. Real protocols like Signal push this further with the **Double Ratchet**,
rotating keys on *every single message*.

---

## How this compares to the real Signal Protocol

This capstone is a faithful *skeleton*. Production protocols add more:

| This project | Real Signal Protocol |
|--------------|----------------------|
| One signed ephemeral DH per session | **X3DH** — several DH combinations + prekeys for async/offline delivery |
| Static session key for the chat | **Double Ratchet** — new key for *every message* |
| Assume identity keys are pre-verified | Safety-number / QR verification + trust-on-first-use |
| In-memory demo | Persistent sessions, multi-device, group messaging |

The *principles*, though, are exactly the ones you just built.

---

## 🎓 You made it

You now understand, from the bytes up, what "end-to-end encrypted" means:

- **Hashing** fingerprints and detects change (01)
- **Symmetric** encryption hides bulk data fast (02)
- **KDFs** turn passwords/secrets into real keys (03)
- **Asymmetric** keys let strangers share secrets (04)
- **Signatures** prove authorship and stop impersonation (05)
- **Diffie-Hellman** agrees on a key in the open (06)
- **E2EE** blends them so only the two ends can read the conversation (07)

Go read the [Signal Protocol docs](https://signal.org/docs/) next — it'll finally make
sense. 🔐
