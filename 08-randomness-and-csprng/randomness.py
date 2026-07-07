"""
Project 08 · Randomness & CSPRNG
================================

Every key, nonce, and salt in this whole course is only as strong as the
RANDOMNESS used to create it. If an attacker can predict your "random" numbers,
they can predict your keys — and none of the fancy math matters anymore.

This has broken REAL systems:
  - Debian OpenSSL (2008): a bug shrank the key space to ~32,767 possibilities.
  - Sony PS3 (2010): a REUSED "random" value leaked the console's signing key.
  - Countless CTF challenges hinge on a predictable random seed.

Key distinction:
  - random  (the `random` module): FAST, PREDICTABLE. Great for games/sims.
             NEVER use it for security. Its output can be reconstructed.
  - secrets / os.urandom: a CSPRNG (Cryptographically Secure PRNG). Draws from
             the OS entropy pool. Unpredictable even if you've seen past output.

Run me:  python randomness.py
"""

import os
import random
import secrets

def line(title=""):
    print("\n" + "=" * 62)
    if title:
        print(title)
        print("=" * 62)

# ---------------------------------------------------------------------------
# 1. The right tools for secure randomness
# ---------------------------------------------------------------------------
def demo_secure_tools():
    line("1. The SECURE tools (use these for anything cryptographic)")
    print(f"secrets.token_bytes(16) : {secrets.token_bytes(16).hex()}  <- keys, salts")
    print(f"secrets.token_hex(16)   : {secrets.token_hex(16)}  <- tokens")
    print(f"os.urandom(12)          : {os.urandom(12).hex()}  <- nonces")
    print(f"secrets.randbelow(6)+1  : {secrets.randbelow(6) + 1}  <- unbiased dice/OTP")
    print("\nAll of these pull from the OS CSPRNG — unpredictable and safe.")

# ---------------------------------------------------------------------------
# 2. Why `random` is DANGEROUS for security: it's reproducible
# ---------------------------------------------------------------------------
def demo_predictable():
    line("2. Why `random` is UNSAFE — seed it, and the future is known")

    # The `random` module is a Mersenne Twister: seed it and output is deterministic.
    random.seed(1234)
    a = [random.randint(0, 999) for _ in range(5)]
    random.seed(1234)
    b = [random.randint(0, 999) for _ in range(5)]
    print(f"random.seed(1234) run 1: {a}")
    print(f"random.seed(1234) run 2: {b}")
    print(f"identical? {a == b}  <- same seed => same 'random' numbers, forever")
    print("\nMany programs seed with the current time or a small counter. An attacker")
    print("who guesses the seed reproduces every key you generated. Game over.")

# ---------------------------------------------------------------------------
# 3. Concrete break: predicting a token made with the WRONG RNG
# ---------------------------------------------------------------------------
def demo_predict_token():
    line("3. Concrete break: forging a 'random' password-reset token")
    print("A site generates reset tokens with random.seed(time)... imagine the")
    print("attacker knows the server started at 'time' = 42.\n")

    def make_token_insecure(seed):
        rng = random.Random(seed)                    # WRONG: predictable PRNG
        return "".join(rng.choice("0123456789abcdef") for _ in range(16))

    real_seed = 42
    victim_token = make_token_insecure(real_seed)
    print(f"victim's token (server used seed={real_seed}): {victim_token}")

    # Attacker brute-forces plausible seeds and regenerates the same token.
    for guess in range(0, 100):
        if make_token_insecure(guess) == victim_token:
            print(f"attacker tried seeds 0..99, MATCH at seed={guess} -> token forged! ❌")
            break

    secure_token = secrets.token_hex(8)
    print(f"\nwith secrets.token_hex(8): {secure_token}")
    print("...there's no seed to guess — 2^64 possibilities, unpredictable. ✅")

# ---------------------------------------------------------------------------
# 4. Entropy: where the OS gets its unpredictability
# ---------------------------------------------------------------------------
def demo_entropy_note():
    line("4. Where does secure randomness come from? (entropy)")
    print("""
    The OS collects ENTROPY (unpredictable physical noise): timing of keystrokes,
    mouse movement, disk/network interrupts, dedicated hardware RNG (RDRAND).
    It mixes this into a pool that feeds the CSPRNG (/dev/urandom, getrandom()).

        physical noise ─▶ [ entropy pool ] ─▶ CSPRNG ─▶ os.urandom() / secrets

    A CSPRNG has a crucial property a normal PRNG lacks:
      even if an attacker sees a LOT of past output, they cannot predict the
      next bit or reconstruct the internal state.
    """)

# ---------------------------------------------------------------------------
# 5. The rules
# ---------------------------------------------------------------------------
def demo_rules():
    line("5. The rules of thumb")
    print("""
    ✅ DO   use `secrets` or `os.urandom()` for keys, nonces, salts, tokens, IVs.
    ✅ DO   let libraries generate keys for you (they use the CSPRNG internally).
    ❌ DON'T use `random`, timestamps, PIDs, or counters as a source of secrets.
    ❌ DON'T "seed" a crypto RNG yourself — that only makes it predictable.
    ❌ DON'T reuse a random value that's meant to be unique (see Project 11).
    """)

if __name__ == "__main__":
    print(__doc__)
    demo_secure_tools()
    demo_predictable()
    demo_predict_token()
    demo_entropy_note()
    demo_rules()
    line()
    print("Done. Next: 09-pki-and-certificates (how do we TRUST a public key?).")
