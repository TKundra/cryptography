"""
Project 13 · CLI Credential Security (how `az` / `aws` / `docker` protect tokens)
=================================================================================

When you run `az login` or `aws sso login`, the CLI gets an access token from
the cloud and CACHES it on your disk so you don't re-login every command. That
cached token is a set of keys to your cloud account. How it's stored is exactly
what recent incidents were about.

TWO different problems, don't confuse them:
  - IN TRANSIT (CLI -> cloud API): that's just TLS/HTTPS -> see Project 10.
  - AT REST (the token cached on your disk) + LOGS: THIS project. This is where
    real CLIs differ, and where Azure CLI had issues:
      * CVE-2023-36052: `az` leaked secrets into CI/CD logs in plaintext.
      * The token cache was historically PLAINTEXT on Linux (encrypted only on
        Windows via DPAPI, macOS via Keychain).

We simulate a tiny cloud CLI ("mycloud") and play the attacker who has read
access to your files/logs (a compromised CI runner, a stolen laptop backup, a
malicious dependency). We compare four storage strategies:

  1. PLAINTEXT          — what several CLIs actually do (AWS credentials file).
  2. BASE64             — looks scrambled, is NOT encryption (Docker/kubectl trap).
  3. OS-KEYRING ENCRYPTED — the right way: key lives in the OS secret store.
  4. LOG LEAKAGE        — the Azure CVE class: secrets printed to logs + redaction.

Everything runs in a throwaway temp directory — your real ~/.azure etc. is untouched.

Run me:  python cli_credentials.py
"""

import base64
import json
import os
import stat
import tempfile

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def line(title=""):
    print("\n" + "=" * 68)
    if title:
        print(title)
        print("=" * 68)

# A realistic-looking (fake) OAuth token, like what `az login` caches.
FAKE_TOKEN = {
    "access_token": "eyJ0eXAiOiJKV1Q.SECRET-ACCESS-TOKEN-grants-full-account-access",
    "refresh_token": "0.ARoA-REFRESH-TOKEN-can-mint-new-access-tokens-for-90-days",
    "expires_in": 3600,
    "subscription": "prod-billing-account",
}

# ===========================================================================
# A simulated OS secret store (Windows DPAPI / macOS Keychain / Linux Secret
# Service). In reality the OS protects these entries with your login session,
# so another user — or a copied file — can't read them. Here we model that as
# an in-process store the "attacker with file access" cannot reach.
# ===========================================================================
class OSKeyring:
    def __init__(self):
        self._store = {}                         # tied to your unlocked OS session

    def set_secret(self, name, value: bytes):
        self._store[name] = value

    def get_secret(self, name) -> bytes:
        return self._store[name]

# ===========================================================================
# The attacker: has read access to your disk and your CI logs. This is the
# realistic threat — not someone who cracks AES, but someone who copies files.
# ===========================================================================
def attacker_reads_file(path, label):
    with open(path, "rb") as f:
        raw = f.read()
    print(f"   😈 attacker exfiltrates {label}:")
    print(f"      raw bytes: {raw[:70]!r}{'...' if len(raw) > 70 else ''}")
    return raw

# ---------------------------------------------------------------------------
# 1. PLAINTEXT — the AWS `~/.aws/credentials` model
# ---------------------------------------------------------------------------
def demo_plaintext(workdir):
    line("1. PLAINTEXT token cache (what the AWS CLI does; old Azure CLI on Linux)")
    path = os.path.join(workdir, "plaintext_cache.json")
    with open(path, "w") as f:
        json.dump(FAKE_TOKEN, f)

    raw = attacker_reads_file(path, "plaintext_cache.json")
    stolen = json.loads(raw)
    print(f"      -> parses instantly. access_token = {stolen['access_token'][:40]}...")
    print("   VERDICT: total game over if the file leaks. The ONLY defense is file")
    print("   permissions — and those don't help against backups, CI artifacts, or")
    print("   a process running as your user (a malicious `npm install`).")

# ---------------------------------------------------------------------------
# 2. BASE64 — the "looks encrypted but isn't" trap (Docker/kubectl secrets)
# ---------------------------------------------------------------------------
def demo_base64(workdir):
    line("2. BASE64 encoding — the #1 misconception: this is NOT encryption")
    path = os.path.join(workdir, "base64_cache.txt")
    encoded = base64.b64encode(json.dumps(FAKE_TOKEN).encode())
    with open(path, "wb") as f:
        f.write(encoded)

    raw = attacker_reads_file(path, "base64_cache.txt")
    print("      looks scrambled... but base64 has NO key. Anyone can decode it:")
    decoded = base64.b64decode(raw)
    print(f"      base64.b64decode(...) -> {json.loads(decoded)['refresh_token'][:40]}...")
    print("   VERDICT: base64 is an ENCODING, not encryption. Docker's config.json and")
    print("   Kubernetes Secrets are base64 by default — people wrongly assume they're safe.")

# ---------------------------------------------------------------------------
# 3. OS-KEYRING ENCRYPTED — the right way (Azure DPAPI / macOS Keychain / gh)
# ---------------------------------------------------------------------------
def demo_encrypted(workdir, keyring: OSKeyring):
    line("3. ENCRYPTED with an OS-keyring key (Azure on Win/Mac; GitHub CLI; the RIGHT way)")

    # On first login the CLI generates a random data key and stores it in the OS
    # keyring (DPAPI/Keychain/Secret Service). Only the on-disk CIPHERTEXT is a file.
    cache_key = AESGCM.generate_key(bit_length=256)
    keyring.set_secret("mycloud-cache-key", cache_key)
    print("   login: random 256-bit key generated -> stored in OS keyring (not on disk).")

    # Encrypt the token cache with AES-GCM (Projects 02/08) before writing it.
    nonce = os.urandom(12)
    ct = AESGCM(cache_key).encrypt(nonce, json.dumps(FAKE_TOKEN).encode(), b"mycloud-v1")
    path = os.path.join(workdir, "encrypted_cache.bin")
    with open(path, "wb") as f:
        f.write(nonce + ct)

    raw = attacker_reads_file(path, "encrypted_cache.bin")
    print("   😈 attacker has the file but NOT the keyring entry (it's bound to your")
    print("      unlocked OS login session). Trying to decrypt without the key:")
    try:
        AESGCM(AESGCM.generate_key(bit_length=256)).decrypt(raw[:12], raw[12:], b"mycloud-v1")
    except Exception as e:
        print(f"      decrypt without the real key -> {type(e).__name__}: FAILS ✅")

    # The real CLI, running as you, fetches the key from the keyring and decrypts.
    key = keyring.get_secret("mycloud-cache-key")
    recovered = json.loads(AESGCM(key).decrypt(raw[:12], raw[12:], b"mycloud-v1"))
    print(f"   the CLI (as you) reads keyring -> decrypts -> {recovered['subscription']!r} ✅")
    print("   VERDICT: stealing the file alone is useless. This is why Azure CLI uses")
    print("   DPAPI (Windows) / Keychain (macOS), and why Linux plaintext was a real gap.")

# ---------------------------------------------------------------------------
# 4. LOG LEAKAGE — the Azure CVE-2023-36052 class, and how to redact
# ---------------------------------------------------------------------------
def demo_log_leak():
    line("4. SECRET LEAKAGE IN LOGS (Azure CLI CVE-2023-36052 class) + redaction")

    print("   Even with a perfectly encrypted cache, a CLI can leak secrets by PRINTING")
    print("   them — into terminal output, CI/CD logs, telemetry, or crash reports.\n")

    def naive_log(msg):                          # what the vulnerable code did
        print(f"      [CI-LOG] {msg}")

    print("   ❌ vulnerable: command echoes the token into the build log")
    naive_log(f"Authenticating with token {FAKE_TOKEN['access_token']}")
    print("      ^ anyone with read access to the CI log now has your token. 💥\n")

    # Redaction: scrub known-sensitive fields before anything is logged.
    SENSITIVE = ("access_token", "refresh_token", "password", "client_secret")

    def redact(text):
        for secret in (FAKE_TOKEN["access_token"], FAKE_TOKEN["refresh_token"]):
            text = text.replace(secret, "***REDACTED***")
        return text

    def safe_log(msg):
        print(f"      [CI-LOG] {redact(msg)}")

    print("   ✅ fixed: redact sensitive values before they ever reach the log sink")
    safe_log(f"Authenticating with token {FAKE_TOKEN['access_token']}")
    print(f"      (also: mark these fields sensitive so they're never serialized: {SENSITIVE})")

# ---------------------------------------------------------------------------
# 5. Defense in depth — the other layers real CLIs rely on
# ---------------------------------------------------------------------------
def demo_defense_in_depth(workdir):
    line("5. Defense in depth — the layers around the crypto")

    # File permissions: necessary but NOT sufficient (doesn't stop same-user malware).
    path = os.path.join(workdir, "encrypted_cache.bin")
    os.chmod(path, 0o600)
    mode = stat.filemode(os.stat(path).st_mode)
    print(f"   • FILE PERMISSIONS  cache set to {mode} (owner-only). Necessary, not sufficient.")
    print("   • SHORT-LIVED TOKENS access tokens expire in ~1h; only the refresh token is")
    print("       long-lived, so a leaked access token has a small blast radius.")
    print("   • SCOPES / LEAST PRIV a token limited to one subscription/scope limits damage.")
    print("   • TLS IN TRANSIT     the token only travels inside HTTPS (Project 10).")
    print("   • OS SECRET STORE    keychain/DPAPI ties the key to your login session.")
    print("   • REVOCATION         a leaked token can be revoked server-side (Project 09 idea).")

def summary():
    line("SUMMARY · how a well-behaved CLI protects your credentials")
    print("""
    STRATEGY              CAN AN ATTACKER WITH FILE/LOG ACCESS READ IT?
    ────────────────────  ────────────────────────────────────────────
    plaintext file        YES — trivially (open + parse)              ❌
    base64 "encoding"     YES — trivially (base64 -d, no key)         ❌
    OS-keyring encrypted  NO  — file alone is useless without the key ✅
    printed to logs       YES — even if the cache is encrypted!       ❌  → redact

    THE RECIPE a good CLI follows:
      login  -> get short-lived token over TLS (Project 10)
             -> AES-GCM encrypt the cache (Projects 02/08)
             -> keep the key in the OS keyring (DPAPI/Keychain/Secret Service)
             -> chmod 0600 the file
             -> NEVER print secrets; redact logs/telemetry (CVE-2023-36052 lesson)
      use    -> read keyring, decrypt, attach token to the HTTPS request
      expiry -> refresh with the refresh token; revoke server-side if leaked

    Reminder: the attacker almost never breaks AES. They read a file, scrape a
    log, or run code as you. Defense is about those paths, not the cipher.
    """)

if __name__ == "__main__":
    print(__doc__)
    keyring = OSKeyring()
    with tempfile.TemporaryDirectory(prefix="mycloud-demo-") as workdir:
        print(f"(using throwaway dir {workdir} — your real ~/.azure, ~/.aws are untouched)")
        demo_plaintext(workdir)
        demo_base64(workdir)
        demo_encrypted(workdir, keyring)
        demo_log_leak()
        demo_defense_in_depth(workdir)
        summary()
    line()
    print("Done. This is the capstone of the 'real-world' track — back to the main README.")
