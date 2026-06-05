"""OIDC protocol helpers: the discovery document and id_token claim assembly.

These turn plain values into the JSON structures OIDC defines. The HTTP wiring
(routes, sessions, client auth) lives in app.py; this module stays transport-free
so the protocol logic is easy to read, mirroring how saml/response.py works.
"""
import secrets

from .jwt import sign_jwt
from saml.utils import utcnow


def discovery_document(issuer: str) -> dict:
    """The `/.well-known/openid-configuration` document.

    Google Workspace reads this from the Issuer URL to learn our endpoints, so
    only the issuer + client id/secret need to be typed into the admin console.
    """
    return {
        "issuer": issuer,
        "authorization_endpoint": issuer + "/oidc/authorize",
        "token_endpoint": issuer + "/oidc/token",
        "userinfo_endpoint": issuer + "/oidc/userinfo",
        "jwks_uri": issuer + "/oidc/jwks",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "email", "profile"],
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "email", "email_verified", "name"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
    }


def new_token(nbytes: int = 32) -> str:
    """An opaque, URL-safe random token (used for auth codes and access tokens)."""
    return secrets.token_urlsafe(nbytes)


def build_id_token(*, issuer, client_id, user, nonce, private_key, kid, scope="", ttl=3600) -> str:
    """Assemble + sign the id_token (the JWT the RP trusts).

    `sub` and `email` are the user's email — Google matches users by the email
    claim, which must equal their Google primary email."""
    now = int(utcnow().timestamp())
    claims = {
        "iss": issuer,
        "sub": user["email"],
        "aud": client_id,
        "azp": client_id,
        "iat": now,
        "exp": now + ttl,
        "email": user["email"],
        "email_verified": True,
    }
    if nonce:
        claims["nonce"] = nonce            # replay protection: RP checks this matches
    if "profile" in (scope or "").split():
        claims["name"] = user["username"]
    return sign_jwt(claims, private_key, kid)


def userinfo_claims(user, scope="") -> dict:
    """Claims returned from /oidc/userinfo for a valid access token."""
    claims = {"sub": user["email"], "email": user["email"], "email_verified": True}
    if "profile" in (scope or "").split():
        claims["name"] = user["username"]
    return claims
