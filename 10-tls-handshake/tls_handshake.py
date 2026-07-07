"""
Project 10 · The TLS 1.3 Handshake (the https:// padlock)
=========================================================

TLS is THE most-used cryptographic protocol on Earth — it's the "S" in HTTPS.
And here's the payoff of this whole course: TLS is not new magic. It's the exact
pieces you already built, assembled into a wire protocol.

We simulate a TLS 1.3 handshake between a browser (client) and a web server,
narrating each step. Pieces in play:

  - PKI / certificate ....... Project 09  (prove the server is really the bank)
  - digital signature ....... Project 05  (server proves it OWNS the cert's key)
  - ECDHE key exchange ...... Project 06  (agree on a session secret; forward secrecy)
  - HKDF .................... Project 03  (shared secret -> session keys)
  - AES-256-GCM ............. Project 02  (encrypt the actual HTTP traffic)
  - CSPRNG randoms .......... Project 08  (client/server random nonces)

Note the split, exactly like real TLS 1.3:
  * The certificate's key is LONG-TERM identity — used only to SIGN (authenticate).
  * A fresh EPHEMERAL ECDHE key does the key agreement -> forward secrecy.

Run me:  python tls_handshake.py
"""

import datetime
import os
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature

NOW = datetime.datetime.now(datetime.timezone.utc)
DAY = datetime.timedelta(days=1)


def line(title=""):
    print("\n" + "=" * 66)
    if title:
        print(title)
        print("=" * 66)


def raw(pub):
    # EC public keys serialize as an X9.62 uncompressed point (not Raw, which is
    # only for X25519/Ed25519). This is the wire format used for the ECDHE share.
    return pub.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


# ---------------------------------------------------------------------------
# Certificate Authority setup (reused idea from Project 09)
# ---------------------------------------------------------------------------
def make_ca(cn):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(NOW - DAY).not_valid_after(NOW + 3650 * DAY)
            .sign(key, hashes.SHA256()))
    return key, cert


def issue_cert(cn, ca_key, ca_cert):
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
            .issuer_name(ca_cert.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(NOW - DAY).not_valid_after(NOW + 365 * DAY)
            .sign(ca_key, hashes.SHA256()))
    return key, cert


# ===========================================================================
# The SERVER (e.g. bank.example.com)
# ===========================================================================
class Server:
    def __init__(self, hostname, ca_key, ca_cert):
        # Long-term identity: a certificate signed by the CA (Project 09).
        self.hostname = hostname
        self.cert_key, self.cert = issue_cert(hostname, ca_key, ca_cert)

    def hello(self, client_random, client_eph_pub_bytes):
        # 1. Pick a server random and a FRESH ephemeral ECDHE key (forward secrecy).
        self.server_random = os.urandom(32)
        self._eph_priv = ec.generate_private_key(ec.SECP256R1())
        server_eph_pub = raw(self._eph_priv.public_key())

        # 2. Build the handshake transcript both sides can reconstruct.
        transcript = client_random + self.server_random + client_eph_pub_bytes + server_eph_pub

        # 3. CertificateVerify: SIGN the transcript with the cert's private key.
        #    This proves the server actually OWNS the key in the certificate
        #    (a stolen/copied cert is useless without the matching private key).
        cert_verify = self.cert_key.sign(transcript, ec.ECDSA(hashes.SHA256()))

        # 4. Derive the shared secret + session key.
        client_eph_pub = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), client_eph_pub_bytes)
        shared = self._eph_priv.exchange(ec.ECDH(), client_eph_pub)
        self.session_key = HKDF(hashes.SHA256(), 32, None, b"tls-demo").derive(shared)

        return {
            "server_random": self.server_random,
            "server_eph_pub": server_eph_pub,
            "certificate": self.cert,       # sent so client can verify identity
            "cert_verify": cert_verify,     # signature over the transcript
        }


# ===========================================================================
# The CLIENT (a browser) — trusts a set of root CAs
# ===========================================================================
class Client:
    def __init__(self, trust_store):
        self.trust_store = trust_store       # {subject_string: ca_cert}

    def connect(self, server, expected_hostname):
        line("STEP 1 · ClientHello")
        client_random = os.urandom(32)
        eph_priv = ec.generate_private_key(ec.SECP256R1())
        client_eph_pub = raw(eph_priv.public_key())
        print(f"   client_random    : {client_random.hex()[:24]}...")
        print(f"   client ECDHE pub : {client_eph_pub.hex()[:24]}...  (ephemeral)")
        print("   -> 'Hi, here's my random + my ephemeral public key. Let's talk.'")

        line("STEP 2 · ServerHello + Certificate + CertificateVerify")
        sh = server.hello(client_random, client_eph_pub)
        print(f"   server_random    : {sh['server_random'].hex()[:24]}...")
        print(f"   server ECDHE pub : {sh['server_eph_pub'].hex()[:24]}...  (ephemeral)")
        print(f"   certificate for  : {sh['certificate'].subject.rfc4514_string()}")
        print(f"   cert_verify sig  : {sh['cert_verify'].hex()[:24]}...")

        line("STEP 3 · Client verifies the server's IDENTITY (Projects 09 + 05)")
        cert = sh["certificate"]

        # 3a. Is the certificate signed by a CA we trust? (chain check, Project 09)
        issuer = cert.issuer.rfc4514_string()
        if issuer not in self.trust_store:
            raise SystemExit("   ❌ certificate issuer not trusted — ABORT")
        ca_cert = self.trust_store[issuer]
        try:
            ca_cert.public_key().verify(
                cert.signature, cert.tbs_certificate_bytes,
                ec.ECDSA(cert.signature_hash_algorithm))
            print(f"   ✅ certificate is signed by trusted '{issuer}'")
        except InvalidSignature:
            raise SystemExit("   ❌ certificate signature invalid — ABORT")

        # 3b. Does the hostname match what we asked for?
        cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        if cn != expected_hostname:
            raise SystemExit(f"   ❌ hostname mismatch ({cn} != {expected_hostname}) — ABORT")
        print(f"   ✅ hostname matches: {cn}")

        # 3c. CertificateVerify: does the server actually hold the cert's PRIVATE key?
        transcript = (client_random + sh["server_random"]
                      + client_eph_pub + sh["server_eph_pub"])
        try:
            cert.public_key().verify(sh["cert_verify"], transcript, ec.ECDSA(hashes.SHA256()))
            print("   ✅ CertificateVerify OK — server proved it owns the cert's private key")
        except InvalidSignature:
            raise SystemExit("   ❌ CertificateVerify failed — impostor! ABORT")

        line("STEP 4 · Both derive the same session key (ECDHE + HKDF)")
        server_eph_pub = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), sh["server_eph_pub"])
        shared = eph_priv.exchange(ec.ECDH(), server_eph_pub)
        self.session_key = HKDF(hashes.SHA256(), 32, None, b"tls-demo").derive(shared)
        print(f"   client session key: {self.session_key.hex()[:24]}...")
        print(f"   server session key: {server.session_key.hex()[:24]}...")
        print(f"   match? {self.session_key == server.session_key}  ✅ (secret never sent)")
        return server


# ---------------------------------------------------------------------------
# Application data: now it's just AES-GCM (Project 02)
# ---------------------------------------------------------------------------
def demo_app_data(client, server):
    line("STEP 5 · Encrypted application data (your actual HTTP request)")
    key = client.session_key
    c_aead, s_aead = AESGCM(key), AESGCM(key)

    req = b"GET /account/balance HTTP/1.1\r\nHost: bank.example.com\r\n\r\n"
    n1 = os.urandom(12)
    ct = c_aead.encrypt(n1, req, None)
    print(f"   browser sends (encrypted): {ct.hex()[:40]}...  <- an eavesdropper sees only this")
    print(f"   server decrypts          : {s_aead.decrypt(n1, ct, None).decode().splitlines()[0]!r}")

    resp = b"HTTP/1.1 200 OK\r\n\r\n{\"balance\": \"$4815.16\"}"
    n2 = os.urandom(12)
    ct2 = s_aead.encrypt(n2, resp, None)
    print(f"   server responds (encrypted): {ct2.hex()[:40]}...")
    print(f"   browser decrypts           : {c_aead.decrypt(n2, ct2, None).decode().splitlines()[-1]!r}")


def demo_summary():
    line("SUMMARY · the handshake in one picture")
    print("""
   BROWSER                                                   SERVER (bank.example.com)
   ───────                                                   ─────────────────────────
   ClientHello ─────────────────────────────────────────────▶
     client_random, client ECDHE pub

              ◀──────────────────────────────── ServerHello + Certificate + CertVerify
                                                  server_random, server ECDHE pub,
                                                  cert (signed by CA), signature

   verify cert chains to a trusted CA .......... Project 09
   verify CertVerify signature ................. Project 05
   ECDHE(client_priv, server_pub) = secret ..... Project 06   ┐ both sides get the
   HKDF(secret) = session keys ................. Project 03   ┘ SAME key, never sent
   ═════════════════════════════════════════════════════════════════════════════
   encrypted HTTP via AES-256-GCM .............. Project 02   (the 🔒 padlock)

   Bonus: because ECDHE keys are EPHEMERAL, TLS 1.3 has forward secrecy —
   stealing the server's cert key later can't decrypt today's recorded traffic.
    """)


if __name__ == "__main__":
    print(__doc__)
    # Setup: a trusted root CA (in the browser's store) and the bank's server.
    ca_key, ca_cert = make_ca("Demo Root CA")
    trust_store = {ca_cert.subject.rfc4514_string(): ca_cert}
    server = Server("bank.example.com", ca_key, ca_cert)

    client = Client(trust_store)
    client.connect(server, expected_hostname="bank.example.com")
    demo_app_data(client, server)
    demo_summary()
    line()
    print("Done. Next: 11-attacks-and-pitfalls (learn crypto by BREAKING it).")
