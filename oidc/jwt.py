"""JWT (JWS compact) + JWK, written by hand. No PyJWT / jose library.

A signed JWT is three base64url segments joined by dots:

    base64url(header) "." base64url(payload) "." base64url(signature)

The signature is RSA-SHA256 (alg "RS256") over the ASCII bytes of
"header.payload". We also expose the RSA public key as a **JWK** so a relying
party can fetch `/oidc/jwks` and verify our id_tokens, and we use the key's
RFC 7638 thumbprint as the `kid` (key id) that ties the two together.
"""
import base64
import hashlib
import json

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding


def b64url(data: bytes) -> str:
    """base64url without padding (as JOSE requires)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _json(obj) -> bytes:
    # Compact, no spaces — keeps the token small and deterministic.
    return json.dumps(obj, separators=(",", ":")).encode("utf-8")


def _b64url_uint(n: int) -> str:
    """A non-negative integer as base64url of its big-endian minimal bytes (JWK n/e)."""
    length = (n.bit_length() + 7) // 8 or 1
    return b64url(n.to_bytes(length, "big"))


def sign_jwt(payload: dict, private_key, kid: str) -> str:
    """Return a compact RS256 JWT for `payload`."""
    header = {"alg": "RS256", "typ": "JWT", "kid": kid}
    signing_input = b64url(_json(header)) + "." + b64url(_json(payload))
    signature = private_key.sign(signing_input.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return signing_input + "." + b64url(signature)


def verify_jwt(token: str, public_key) -> dict:
    """Verify an RS256 JWT and return its payload. Raises if the signature is bad.

    Used by the self-test (and handy for understanding the RP's side)."""
    header_b64, payload_b64, sig_b64 = token.split(".")
    signing_input = (header_b64 + "." + payload_b64).encode("ascii")
    public_key.verify(b64url_decode(sig_b64), signing_input, padding.PKCS1v15(), hashes.SHA256())
    return json.loads(b64url_decode(payload_b64))


def public_jwk(public_key, kid: str) -> dict:
    """The RSA public key as a JWK (what /oidc/jwks serves)."""
    numbers = public_key.public_numbers()
    return {
        "kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
        "n": _b64url_uint(numbers.n), "e": _b64url_uint(numbers.e),
    }


def jwk_thumbprint(public_key) -> str:
    """RFC 7638 JWK thumbprint -> used as the stable `kid`.

    The canonical JWK for the hash contains only the required members, in
    lexicographic order (e, kty, n), with no whitespace."""
    numbers = public_key.public_numbers()
    canonical = json.dumps(
        {"e": _b64url_uint(numbers.e), "kty": "RSA", "n": _b64url_uint(numbers.n)},
        separators=(",", ":"), sort_keys=True,
    ).encode("ascii")
    return b64url(hashlib.sha256(canonical).digest())
