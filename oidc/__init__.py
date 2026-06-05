"""Hand-written OpenID Connect (OIDC) provider primitives — no OIDC/JWT library.

This is the OIDC counterpart to the `saml/` package. Where SAML signs an XML
<Assertion>, OIDC signs a JSON **id_token** (a JWT). We build the JWT by hand in
`jwt.py` (only `cryptography` for the RSA-SHA256, like SAML's xmldsig), and the
protocol helpers (discovery document, id_token claims) live in `provider.py`.

Roles, OIDC vocabulary:
  * OpenID Provider (OP)  = this IdP            (SAML calls it the IdP)
  * Relying Party  (RP)   = the app, e.g. Google (SAML calls it the SP)

Flow implemented: **Authorization Code** (the only flow Google Workspace allows):
  1. RP -> /oidc/authorize    we authenticate the user, hand back a short-lived `code`
  2. RP -> /oidc/token        RP swaps the code (+ client secret) for an `id_token`
  3. RP -> /oidc/userinfo     optional: fetch claims with the access token
The RP verifies the id_token's RS256 signature using /oidc/jwks.
"""
