#!/usr/bin/env python3
"""Offline self-test of the SAML signing path -- no server, no network.

It builds a signed Response, then independently verifies:
  1. the enveloped XML signature (recompute digest + RSA-verify SignedInfo);
  2. the key SAML fields Google requires (NameID/email, Audience, Recipient,
     Conditions, InResponseTo).
Exits non-zero on any failure, so it doubles as a CI smoke check.
"""
import os
import sys
from datetime import timedelta

from lxml import etree
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from saml.response import build_response, SAML, SAMLP   # noqa: E402
from saml.xmldsig import verify_signature, DS           # noqa: E402

CERT_PEM = None  # filled in main()


def _a(t): return "{%s}%s" % (SAML, t)


def main():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    # Self-signed throwaway cert for the test.
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from saml.utils import utcnow
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(utcnow() - timedelta(days=1))
            .not_valid_after(utcnow() + timedelta(days=1))
            .sign(key, hashes.SHA256()))
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()

    xml, resp_id = build_response(
        idp_entity_id="https://sso.example.com/saml/metadata",
        sp_entity_id="https://accounts.google.com/samlrp/EXAMPLE",
        acs_url="https://accounts.google.com/samlrp/EXAMPLE/acs",
        user_email="alice@example.com",
        in_response_to="_req12345",
        private_key=key, cert_pem=cert_pem,
    )
    root = etree.fromstring(xml)
    assertion = root.find(_a("Assertion"))

    checks = []

    def check(label, cond):
        checks.append((label, bool(cond)))

    check("signature verifies", verify_signature(assertion, key.public_key()))
    check("tamper is detected (flip email -> must fail)",
          not _verify_tampered(xml, key.public_key()))

    nameid = assertion.find(_a("Subject") + "/" + _a("NameID"))
    check("NameID is the email", nameid is not None and nameid.text == "alice@example.com")
    check("NameID format = emailAddress",
          nameid.get("Format") == "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress")

    audience = assertion.find(_a("Conditions") + "/" + _a("AudienceRestriction") + "/" + _a("Audience"))
    check("Audience = SP entityID", audience is not None and
          audience.text == "https://accounts.google.com/samlrp/EXAMPLE")

    scd = assertion.find(_a("Subject") + "/" + _a("SubjectConfirmation") + "/" + _a("SubjectConfirmationData"))
    check("Recipient = ACS URL",
          scd.get("Recipient") == "https://accounts.google.com/samlrp/EXAMPLE/acs")
    check("InResponseTo echoed in SubjectConfirmationData", scd.get("InResponseTo") == "_req12345")

    cond = assertion.find(_a("Conditions"))
    check("Conditions has NotBefore + NotOnOrAfter",
          cond.get("NotBefore") and cond.get("NotOnOrAfter"))
    check("Response echoes InResponseTo", root.get("InResponseTo") == "_req12345")
    check("Signature sits right after Issuer (index 1)",
          assertion[0].tag == _a("Issuer") and assertion[1].tag == "{%s}Signature" % DS)

    ok = True
    for label, passed in checks:
        print(("PASS" if passed else "FAIL"), label)
        ok = ok and passed
    print("\n%d/%d checks passed" % (sum(p for _, p in checks), len(checks)))
    sys.exit(0 if ok else 1)


def _verify_tampered(xml, public_key):
    """Flip the email in the signed assertion; verification must now fail."""
    root = etree.fromstring(xml.replace(b"alice@example.com", b"mallory@evil.com"))
    assertion = root.find(_a("Assertion"))
    try:
        return verify_signature(assertion, public_key)
    except Exception:
        return False


if __name__ == "__main__":
    main()
