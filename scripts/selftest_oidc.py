#!/usr/bin/env python3
"""Offline self-test of the OIDC signing path — no server, no network.

Builds an id_token and independently verifies:
  1. the RS256 JWT signature (and that tampering is detected);
  2. the discovery document + JWKS are well-formed (kid matches the thumbprint);
  3. the id_token carries the claims Google needs (iss, aud, email, nonce, exp>iat).
Exits non-zero on any failure.
"""
import os
import sys

from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from oidc.jwt import verify_jwt, public_jwk, jwk_thumbprint, b64url_decode   # noqa: E402
from oidc.provider import discovery_document, build_id_token                 # noqa: E402

results = []


def check(label, cond):
    results.append((label, bool(cond)))


def main():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = key.public_key()
    kid = jwk_thumbprint(pub)
    issuer = "https://sso.example.com"
    user = {"email": "alice@example.com", "username": "alice"}

    token = build_id_token(issuer=issuer, client_id="fsm-abc123", user=user,
                           nonce="n-0S6_WzA2Mj", private_key=key, kid=kid, scope="openid email profile")

    payload = verify_jwt(token, pub)              # raises if signature invalid
    check("id_token signature verifies", True)
    check("iss correct", payload["iss"] == issuer)
    check("aud = client_id", payload["aud"] == "fsm-abc123")
    check("sub + email = user email", payload["sub"] == "alice@example.com"
          and payload["email"] == "alice@example.com")
    check("email_verified true", payload["email_verified"] is True)
    check("nonce echoed", payload["nonce"] == "n-0S6_WzA2Mj")
    check("name present with profile scope", payload.get("name") == "alice")
    check("exp is after iat", payload["exp"] > payload["iat"])

    # Tamper: flip the email inside the payload segment -> signature must fail.
    h, p, s = token.split(".")
    bad = h + "." + p[:-2] + ("aa" if p[-2:] != "aa" else "bb") + "." + s
    try:
        verify_jwt(bad, pub)
        check("tampered id_token rejected", False)
    except Exception:
        check("tampered id_token rejected", True)

    # Discovery document
    disco = discovery_document(issuer)
    check("discovery issuer matches", disco["issuer"] == issuer)
    check("discovery advertises code flow", disco["response_types_supported"] == ["code"])
    check("discovery jwks_uri set", disco["jwks_uri"] == issuer + "/oidc/jwks")
    check("discovery RS256", "RS256" in disco["id_token_signing_alg_values_supported"])

    # JWKS
    jwk = public_jwk(pub, kid)
    check("jwk kid matches thumbprint", jwk["kid"] == kid)
    check("jwk has n and e", bool(jwk["n"]) and bool(jwk["e"]))
    # The JWK modulus must equal the real key modulus.
    n_from_jwk = int.from_bytes(b64url_decode(jwk["n"]), "big")
    check("jwk modulus matches key", n_from_jwk == pub.public_numbers().n)

    ok = True
    for label, passed in results:
        print(("PASS" if passed else "FAIL"), label)
        ok = ok and passed
    print("\n%d/%d checks passed" % (sum(p for _, p in results), len(results)))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
