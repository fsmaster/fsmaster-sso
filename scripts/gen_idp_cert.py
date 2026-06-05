#!/usr/bin/env python3
"""Generate the IdP's self-signed RSA signing key + certificate.

This is the certificate whose public half you give to Service Providers (Google
Workspace 'Verification certificate'). It only signs SAML assertions -- it has
nothing to do with the TLS certificate nginx/Let's Encrypt serves. Default
validity is 10 years; the private key is written 0600.

Usage:
  python scripts/gen_idp_cert.py [--force]
"""
import os
import sys
from datetime import timedelta

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import Config           # noqa: E402
from saml.utils import utcnow       # noqa: E402


def main():
    cfg = Config()
    os.makedirs(cfg.INSTANCE_DIR, exist_ok=True)
    force = "--force" in sys.argv

    if os.path.exists(cfg.IDP_KEY_PATH) and not force:
        print("Key already exists at %s -- use --force to overwrite." % cfg.IDP_KEY_PATH)
        return

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "sso.example.com"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "fsmaster SSO IdP"),
    ])
    now = utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )

    with open(cfg.IDP_KEY_PATH, "wb") as f:
        f.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ))
    os.chmod(cfg.IDP_KEY_PATH, 0o600)
    with open(cfg.IDP_CERT_PATH, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

    print("Wrote private key:", cfg.IDP_KEY_PATH)
    print("Wrote certificate:", cfg.IDP_CERT_PATH)


if __name__ == "__main__":
    main()
