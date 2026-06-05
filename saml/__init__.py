"""Hand-written SAML 2.0 IdP primitives (no third-party SAML library).

Modules:
  utils          - base64 / DEFLATE helpers, ID + timestamp generators
  xmldsig        - enveloped XML Digital Signature (exclusive C14N, RSA-SHA256)
  authn_request  - decode + parse an SP <AuthnRequest>
  response       - build a signed SAML <Response> carrying an <Assertion>
  metadata       - build IdP SAML metadata
"""
