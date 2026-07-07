# 10 · The TLS 1.3 Handshake 🔒🌐

> **Goal:** see the payoff of the whole course — the padlock in your browser is *just the
> pieces you already built*, assembled into one protocol. TLS is the "S" in HTTPS and the
> most-used crypto protocol on Earth.

Run it:
```bash
python tls_handshake.py
```

---

## The big reveal

Every project so far was a Lego brick. TLS is the finished model:

```
   ┌───────────────────────────────────────────────────────────────────────────┐
   │                        TLS 1.3 HANDSHAKE                                  │
   ├───────────────────────────────────────────────────────────────────────────┤
   │  Project 09 · certificate      → prove the server is really the bank      │
   │  Project 05 · signature        → server proves it OWNS the cert's key     │
   │  Project 06 · ECDHE exchange   → agree on a session secret + fwd secrecy  │
   │  Project 03 · HKDF             → shared secret → session keys             │
   │  Project 02 · AES-256-GCM      → encrypt the actual HTTP traffic          │
   │  Project 08 · CSPRNG randoms   → the client/server "randoms"              │
   └───────────────────────────────────────────────────────────────────────────┘
```

There's genuinely nothing new here — that's the point.

---

## Two keys, two jobs (the crucial TLS 1.3 design)

A common confusion: *which* key does the encryption? Answer — **not the certificate's.**

```
   CERTIFICATE KEY (long-term identity)        EPHEMERAL ECDHE KEY (per-connection)
   ────────────────────────────────────        ─────────────────────────────────────
   lives for months/years, in the cert         freshly made for THIS handshake, then
   used ONLY to SIGN (prove identity)          thrown away
   → authentication                            used for the key AGREEMENT
                                               → confidentiality + FORWARD SECRECY
```

Separating them is *why* TLS 1.3 has forward secrecy: even if the server's long-term
certificate key is stolen next year, the ephemeral keys that actually encrypted today's
traffic are long gone — so recorded traffic stays safe.

---

## The handshake, step by step

```
   BROWSER (client)                                    SERVER (bank.example.com)
   ────────────────                                    ─────────────────────────

   [1] ClientHello ──────────────────────────────────▶
        • client_random  (32 random bytes, Project 08)
        • client's EPHEMERAL ECDHE public key

              ◀────────────────────────────── [2] ServerHello + Certificate + CertVerify
                                                    • server_random
                                                    • server's EPHEMERAL ECDHE public key
                                                    • Certificate (signed by a CA)
                                                    • CertificateVerify = a SIGNATURE
                                                      over the whole transcript so far

   [3] CLIENT VERIFIES THE SERVER'S IDENTITY:
        (a) cert chains to a trusted root CA?  ······ Project 09  ✅
        (b) hostname in cert == the site I asked for? ✅
        (c) CertVerify signature valid?  ············ Project 05  ✅
            └─ proves the server holds the cert's PRIVATE key
               (a stolen copy of the cert alone is useless)

   [4] BOTH SIDES DERIVE THE SAME SESSION KEY:
        ECDHE(my_ephemeral_priv, their_ephemeral_pub) = shared secret ·· Project 06
        HKDF(shared secret) = session keys ····························· Project 03
        (identical on both ends — the secret itself is NEVER transmitted)

   ═══════════════════ handshake done; secure channel established ═══════════════════

   [5] APPLICATION DATA (your real HTTP request/response):
        encrypted with AES-256-GCM under the session key ··············· Project 02
        GET /account/balance   ──🔒──▶   an eavesdropper sees only ciphertext
```

---

## Why CertificateVerify matters (a subtle but vital step)

A certificate is *public* — anyone can copy the bytes. So how do you know the server
sending it actually *is* the bank and not someone replaying the bank's cert?

```
   The server SIGNS the live handshake transcript with the cert's PRIVATE key.
        │
        ▼
   Only the true owner of that private key can produce a signature that verifies
   against the public key in the certificate.  → impersonation blocked ✅
```

This binds "here's my identity (cert)" to "and I can prove I own it right now (signature)."

---

## What the demo shows

- Builds a trusted **Root CA** and a server cert for `bank.example.com` (Project 09).
- Runs the full ClientHello → ServerHello → verify → key-derivation exchange.
- Confirms **both sides compute the identical session key** without ever sending it.
- Sends a real (encrypted) HTTP request/response over the established channel.

---

## How this maps to real TLS 1.3

| This demo | Real TLS 1.3 |
|-----------|--------------|
| One CA, one leaf cert | Root → intermediate → leaf chains, revocation, SNI |
| Single session key | Separate handshake & application keys, key updates |
| CertVerify + implicit finish | Explicit `Finished` MAC over the transcript both ways |
| ECDHE over P-256 | ECDHE over X25519/P-256, plus optional PSK/0-RTT resumption |
| In-process objects | TCP sockets, record layer, framing, alerts |

Same skeleton, same primitives — production just hardens every joint.

> 💡 **Try the real thing:** Python's built-in `ssl` module can do an actual TLS
> handshake over a socket using a cert you generate with Project 09's code. The concepts
> are exactly what you see here.

---

## Key takeaways

- TLS = **certificate (09) + signature (05) + ECDHE (06) + HKDF (03) + AES-GCM (02)**.
- The **certificate key authenticates**; a separate **ephemeral key encrypts** → forward secrecy.
- **CertificateVerify** proves the server owns its cert's private key, right now.
- After the handshake, it's "just" symmetric encryption of your HTTP traffic.

**Next up → [11 · Attacks & Pitfalls](../11-attacks-and-pitfalls/)** — the best way to
*trust* crypto is to watch it break when used wrong.
