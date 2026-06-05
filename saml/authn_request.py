"""Decode and parse an SP's <samlp:AuthnRequest>.

When a user hits a Google service while not signed in, Google (the Service
Provider) sends the browser to our SSO URL with a `SAMLRequest` parameter. With
the HTTP-Redirect binding that value is raw-DEFLATE + base64 in the query
string; with the HTTP-POST binding it is plain base64 in a form field. We only
need a few fields out of it: the request ID (to echo as InResponseTo), the
Issuer (to match a registered SP), and optionally the ACS URL.

Security: we parse with entity resolution and network access disabled to avoid
XXE / SSRF via a hostile SAMLRequest.
"""
from lxml import etree

from .utils import inflate_b64, b64decode

SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
SAML = "urn:oasis:names:tc:SAML:2.0:assertion"

# A deliberately locked-down parser: no DTD loading, no entity expansion, no network.
_SAFE_PARSER = etree.XMLParser(
    resolve_entities=False, no_network=True, load_dtd=False, dtd_validation=False, huge_tree=False
)


class AuthnRequest:
    def __init__(self, id, issuer, acs_url, raw_xml=None):
        self.id = id
        self.issuer = issuer
        self.acs_url = acs_url
        self.raw_xml = raw_xml

    def __repr__(self):
        return "<AuthnRequest id=%r issuer=%r acs=%r>" % (self.id, self.issuer, self.acs_url)


def parse_authn_request(saml_request_b64: str, binding: str = "redirect") -> AuthnRequest:
    """Decode (per binding) and pull the fields we care about out of an AuthnRequest."""
    if binding == "redirect":
        xml = inflate_b64(saml_request_b64)
    elif binding == "post":
        xml = b64decode(saml_request_b64)
    else:
        raise ValueError("unknown binding %r" % binding)

    root = etree.fromstring(xml, _SAFE_PARSER)
    if root.tag != "{%s}AuthnRequest" % SAMLP:
        raise ValueError("not an AuthnRequest: %s" % root.tag)

    issuer_el = root.find("{%s}Issuer" % SAML)
    return AuthnRequest(
        id=root.get("ID"),
        issuer=(issuer_el.text.strip() if issuer_el is not None and issuer_el.text else None),
        acs_url=root.get("AssertionConsumerServiceURL"),
        raw_xml=xml,
    )
