"""
Project 09 · PKI & Certificates
===============================

Every earlier project quietly assumed: "Alice already has Bob's REAL public key."
But how? If she just downloads a key labeled "Bob", an attacker could hand her
their own key instead (the man-in-the-middle from Projects 04 & 06).

PKI (Public Key Infrastructure) solves this with CERTIFICATES and a chain of
TRUST. A certificate is simply:

        "This public key belongs to THIS identity"
         ...SIGNED by someone you already trust.

It's Project 05 (signatures) applied to public keys themselves. Trust is
delegated down a chain from a small set of pre-trusted "root" authorities.

We use real X.509 certificates (the format behind every https:// site) via the
`cryptography` library. We'll build our own tiny Certificate Authority, issue a
certificate to a website, verify the chain, and watch an impostor get rejected.

Run me:  python pki.py
"""

import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.exceptions import InvalidSignature

def line(title=""):
    print("\n" + "=" * 64)
    if title:
        print(title)
        print("=" * 64)


NOW = datetime.datetime.now(datetime.timezone.utc)
DAY = datetime.timedelta(days=1)

# ---------------------------------------------------------------------------
# Helpers to build a self-signed CA and to have the CA sign someone's cert.
# ---------------------------------------------------------------------------
def make_ca(common_name):
    """Create a self-signed root Certificate Authority."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)                       # self-signed: subject == issuer
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - DAY)
        .not_valid_after(NOW + 3650 * DAY)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())              # signs itself with its OWN key
    )
    return key, cert

def issue_cert(subject_cn, ca_key, ca_cert):
    """The CA issues (signs) a certificate binding a new key to `subject_cn`."""
    subject_key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)]))
        .issuer_name(ca_cert.subject)            # issued BY the CA
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - DAY)
        .not_valid_after(NOW + 365 * DAY)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())           # <-- signed with the CA's PRIVATE key
    )
    return subject_key, cert

def verify_signed_by(child_cert, issuer_cert):
    """Check that `child_cert` was really signed by `issuer_cert`'s key.

    This is the heart of chain validation: use the issuer's PUBLIC key to verify
    the signature the issuer placed over the child's contents (Project 05).
    """
    issuer_pub = issuer_cert.public_key()
    issuer_pub.verify(
        child_cert.signature,
        child_cert.tbs_certificate_bytes,        # the exact bytes that were signed
        ec.ECDSA(child_cert.signature_hash_algorithm),
    )

# ---------------------------------------------------------------------------
# 1. What's inside a certificate
# ---------------------------------------------------------------------------
def demo_anatomy(cert):
    line("1. Anatomy of a certificate (a signed 'ID card' for a public key)")
    print(f"  Subject (who it's for) : {cert.subject.rfc4514_string()}")
    print(f"  Issuer  (who vouches)  : {cert.issuer.rfc4514_string()}")
    print(f"  Valid from             : {cert.not_valid_before_utc.date()}")
    print(f"  Valid until            : {cert.not_valid_after_utc.date()}")
    print(f"  Serial number          : {cert.serial_number}")
    print(f"  Public key algorithm   : EC (SECP256R1)")
    print(f"  Signature (by issuer)  : {cert.signature.hex()[:48]}...")
    print("\n  In one line: 'this identity owns this public key' + the issuer's signature.")

# ---------------------------------------------------------------------------
# 2 & 3. Build the chain of trust and verify it
# ---------------------------------------------------------------------------
def demo_chain():
    line("2. Build a chain of trust: Root CA -> website certificate")

    ca_key, ca_cert = make_ca("Demo Root CA")
    site_key, site_cert = issue_cert("bank.example.com", ca_key, ca_cert)

    print("""
        ┌────────────────────┐   signs   ┌──────────────────────────┐
        │   Demo Root CA     │ ────────▶ │  bank.example.com cert   │
        │ (self-signed root, │           │ (issued by the Root CA)  │
        │  pre-trusted)      │           │                          │
        └────────────────────┘           └──────────────────────────┘
    """)

    line("3. Verify the chain (what your browser does on every https:// visit)")
    # Step A: does the site cert's signature check out against the CA's key?
    try:
        verify_signed_by(site_cert, ca_cert)
        print("  ✅ site cert was really signed by 'Demo Root CA'")
    except InvalidSignature:
        print("  ❌ signature mismatch")

    # Step B: is the CA one we actually trust? (self-signed root in our trust store)
    trust_store = {ca_cert.subject.rfc4514_string(): ca_cert}
    trusted = site_cert.issuer.rfc4514_string() in trust_store
    print(f"  ✅ issuer 'Demo Root CA' is in our trust store: {trusted}")
    print("\n  Both checks pass -> the browser shows the 🔒 padlock and trusts the key.")
    return ca_key, ca_cert, site_key, site_cert, trust_store

# ---------------------------------------------------------------------------
# 4. An impostor without the CA's signature is rejected
# ---------------------------------------------------------------------------
def demo_impostor(trust_store):
    line("4. Impostor attack: a fake 'bank.example.com' cert")

    # Eve makes her OWN CA and issues herself a cert claiming to be the bank.
    eve_ca_key, eve_ca_cert = make_ca("Eve's Totally Legit CA")
    _, fake_site = issue_cert("bank.example.com", eve_ca_key, eve_ca_cert)

    print("  Eve creates a cert that SAYS 'bank.example.com'... but it's signed by")
    print("  'Eve's Totally Legit CA', which nobody trusts.\n")

    # The name matches, but the issuer is not in our trust store.
    trusted_issuer = fake_site.issuer.rfc4514_string() in trust_store
    print(f"  is Eve's issuer in the browser trust store? {trusted_issuer}  -> REJECTED ❌")

    # Even if Eve claims it was signed by the real Root CA, the signature won't verify.
    print("  Eve can't forge the real CA's signature either (no CA private key).")
    print("  This is why simply naming yourself 'bank.example.com' isn't enough.")

# ---------------------------------------------------------------------------
# 5. The bigger picture
# ---------------------------------------------------------------------------
def demo_bigpicture():
    line("5. The trust model, and its trade-offs")
    print("""
    Real chains are usually 3 links deep:

        Root CA  ──signs──▶  Intermediate CA  ──signs──▶  yoursite.com
        (offline, in your    (does day-to-day             (the 'leaf' cert
         OS/browser store)    issuing)                      your server holds)

    Your browser/OS ships with ~100–150 pre-trusted ROOT certificates. Trust
    flows down the chain from them.

    Trade-offs & extras you should know the names of:
      - Any trusted CA can vouch for ANY site -> a compromised CA is dangerous
        (this has happened: DigiNotar, 2011).
      - REVOCATION: cancelling a cert early (CRL / OCSP) if a key is stolen.
      - Let's Encrypt + ACME: free, automated certs that made HTTPS universal.
      - Certificate Transparency: public logs so mis-issued certs get noticed.
      - The alternative model — no central CAs — is the 'web of trust' (PGP/GPG),
        where people sign each other's keys directly.
    """)

if __name__ == "__main__":
    print(__doc__)
    ca_key, ca_cert = make_ca("Demo Root CA")
    _, sample = issue_cert("bank.example.com", ca_key, ca_cert)
    demo_anatomy(sample)
    _, _, _, _, trust_store = demo_chain()
    demo_impostor(trust_store)
    demo_bigpicture()
    line()
    print("Done. Next: 10-tls-handshake (watch PKI + DH + AEAD form the https:// padlock).")
