# 13 · CLI Credential Security 🔑💻

> **Goal:** understand how tools like **Azure CLI, AWS CLI, gcloud, Docker, and `gh`**
> protect the credentials they cache on your machine — and why real incidents (like the
> Azure CLI ones) happened. Inspired by your question about the Azure CLI compromise.

Run it:
```bash
python cli_credentials.py
```
(It runs entirely in a throwaway temp directory — your real `~/.azure`, `~/.aws` are untouched.)

---

## First: two very different questions

People ask "how does a CLI encrypt its data?" but there are **two separate things**:

```
   ┌───────────────────────────────────────────────────────────────────────────┐
   │  IN TRANSIT   CLI ──HTTPS──▶ cloud API                                    │
   │               → just TLS. Nothing custom. You built this in Project 10.   │
   ├───────────────────────────────────────────────────────────────────────────┤
   │  AT REST      the token the CLI CACHES on your disk after `login`         │
   │               → THIS is where CLIs differ wildly and where breaches occur.│
   └───────────────────────────────────────────────────────────────────────────┘
```

The Azure CLI issues were about the **at-rest + logging** side:

- **CVE-2023-36052** — `az` commands could print secrets (keys, connection strings) into
  **CI/CD build logs** in plaintext.
- Historically the Azure **token cache** (`~/.azure/msal_token_cache.json`) was
  **plaintext on Linux**, encrypted only on Windows (DPAPI) and macOS (Keychain).

So the real lesson isn't "what cipher" — it's **where the secret lives and who can read it.**

---

## What a CLI actually caches

When you run `az login` / `aws sso login`, the CLI receives an **OAuth token** and saves
it so every later command is instant:

```
   access_token   (short-lived, ~1h)   ── the key that grants API access right now
   refresh_token  (long-lived, ~90d)   ── can mint NEW access tokens; VERY sensitive
   subscription / account, scopes, expiry
```

Steal that cache and you *are* the user — no password needed. So how it's stored matters.

---

## The realistic threat model

```
   The attacker almost NEVER breaks AES. Instead they:
     • copy a file        (stolen laptop, backup, leaked CI artifact)
     • scrape a log       (CI/CD output, telemetry, crash dump)
     • run code as you    (a malicious `npm install` / pip package)
```

Every defense below is judged by one question: **"if the attacker reads the file or the
log, are you owned?"**

---

## The four strategies, worst to best

### 1. Plaintext file — *the AWS CLI model* ❌

```
   ~/.aws/credentials  ┌───────────────────────────────────┐
                       │ {"access_token": "eyJ0...SECRET"} │  ← open + read, done
                       └───────────────────────────────────┘
   Defense: file permissions (chmod 600) ONLY.
   Doesn't help against: backups, CI artifacts, or malware running as you.
```

### 2. Base64 — *the "looks encrypted but isn't" trap* ❌

This is the **#1 misconception in the whole field.** Base64 is an *encoding*, not
encryption — **there is no key**, so anyone can reverse it.

```
   "eyJhY2Nlc3Nfd..."  ──base64 -d──▶  {"access_token": "...SECRET"}
        looks scary                       trivially decoded, no key needed
```

⚠️ **Docker's `~/.docker/config.json` and Kubernetes Secrets are base64 by default.**
Many people wrongly believe that protects them. It does not.

### 3. OS-keyring-encrypted — *the right way* ✅

The CLI generates a random key, **encrypts the cache with AES-GCM**, and stores the *key*
in the **OS secret store** — not on disk. The file on disk is useless without the key,
and the key is bound to your unlocked OS login session.

```
        ┌───────────────────────────┐        ┌────────────────────────────┐
        │  OS SECRET STORE          │        │ disk file (just ciphertext)│
        │  ─────────────────        │        │ ─────────────────────────  │
        │  Windows : DPAPI          │  key   │ nonce + AES-GCM(token)     │
        │  macOS   : Keychain       │◀──────▶│                            │
        │  Linux   : Secret Service │        │ 😈 attacker copies THIS    │
        │  (gnome-keyring / kwallet)│        │    → InvalidTag, useless   │
        └───────────────────────────┘        └────────────────────────────┘
              ▲ bound to your login              ▲ no key here
              session; a copied file
              can't reach it
```

This is what **Azure CLI does on Windows/macOS** and what the **GitHub CLI (`gh`)** does
when a keyring is available. The Linux-plaintext gap existed because there wasn't always a
keyring backend present.

### 4. …but even a perfect cache leaks if you PRINT it ❌ → redact

This is the **CVE-2023-36052 class**: the cache can be flawless, yet a command *echoes*
the token into a log.

```
   ❌  [CI-LOG] Authenticating with token eyJ0...SECRET-ACCESS-TOKEN
                                          └─ now in the build log forever 💥

   ✅  [CI-LOG] Authenticating with token ***REDACTED***
       + mark fields sensitive so they're never serialized into telemetry/crash dumps
```

---

## The scoreboard (what the demo proves)

```
   STRATEGY               ATTACKER WITH FILE/LOG ACCESS READS IT?
   ─────────────────────  ────────────────────────────────────────
   plaintext file         YES — open + parse                    ❌
   base64 "encoding"      YES — base64 -d, no key               ❌
   OS-keyring encrypted   NO  — file alone is useless           ✅
   printed to a log       YES — even if the cache is encrypted  ❌  → redact
```

---

## The full recipe a well-behaved CLI follows

```
   LOGIN   ── get a SHORT-LIVED token over TLS ............... Project 10
           ── AES-GCM encrypt the token cache ............... Projects 02 + 08
           ── store the key in the OS keyring (DPAPI/Keychain/Secret Service)
           ── chmod 0600 the cache file
           ── NEVER print secrets; redact logs & telemetry .. (CVE-2023-36052 lesson)
   USE     ── read key from keyring → decrypt → attach token to the HTTPS request
   EXPIRY  ── refresh with the refresh token; revoke server-side if a leak is found
```

Notice it reuses almost everything from this course: **AES-GCM (02)**, **randomness (08)**,
**TLS (10)**, and the recurring lesson from **attacks (11)** — misuse, not math, is the enemy.

---

## Defense in depth (the layers around the crypto)

| Layer | Why it helps | Limit |
|-------|-------------|-------|
| File permissions `0600` | keeps other *users* out | useless vs. same-user malware / backups |
| OS secret store | key isn't on disk; tied to login session | the strongest single control |
| Short-lived access tokens | a leaked token expires fast | refresh token still sensitive |
| Least-privilege scopes | limits blast radius of a leak | needs correct scoping |
| Log redaction | stops the CVE-class leak | must cover *all* sinks (telemetry, crash) |
| Server-side revocation | kill a token after a known leak | needs detection first |

---

## Try it on your real machine (safely, read-only)

```bash
# See how YOUR installed CLIs store credentials (don't paste the contents anywhere):
ls -l ~/.aws/credentials            2>/dev/null   # AWS: plaintext INI
ls -l ~/.azure/msal_token_cache.*   2>/dev/null   # Azure: encrypted on Win/Mac
cat  ~/.docker/config.json          2>/dev/null   # Docker: base64 OR a credsStore helper
```
Look for `"credsStore"` / `"credHelpers"` in the Docker config — that means it's using the
OS keyring (good) instead of base64 (not).

---

## Key takeaways

- CLIs use **TLS in transit** (Project 10); the interesting part is **at-rest** tokens.
- **base64 is not encryption** — no key, trivially reversed (the Docker/k8s trap).
- The right pattern: **AES-GCM-encrypt the cache, keep the key in the OS keyring.**
- **Encrypted storage doesn't help if you print the secret to a log** (the Azure CVE).
- Real attacks read files, scrape logs, and run as you — **defense targets those paths.**

**← Back to the [main README](../README.md)** for the full curriculum map.
