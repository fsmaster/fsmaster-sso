"""Build the IdP's SAML metadata document.

This is the machine-readable description of our IdP that an SP can consume:
our entityID, the SSO endpoint(s) and their bindings, and the X.509 certificate
used to verify our signatures. Google Workspace doesn't strictly require you to
upload metadata (you type the values in), but exposing it is standard and makes
the cert easy to fetch.
"""
from lxml import etree

from .xmldsig import cert_body

MD = "urn:oasis:names:tc:SAML:2.0:metadata"
DS = "http://www.w3.org/2000/09/xmldsig#"
SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
NAMEID_EMAIL = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
BIND_REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
BIND_POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"


def _md(tag):
    return "{%s}%s" % (MD, tag)


def _dsig(tag):
    return "{%s}%s" % (DS, tag)


def build_metadata(idp_entity_id, sso_url, slo_url, cert_pem) -> bytes:
    nsmap = {"md": MD, "ds": DS}
    ed = etree.Element(_md("EntityDescriptor"), nsmap=nsmap)
    ed.set("entityID", idp_entity_id)

    idp = etree.SubElement(ed, _md("IDPSSODescriptor"))
    idp.set("protocolSupportEnumeration", SAMLP)
    idp.set("WantAuthnRequestsSigned", "false")

    # Signing key. Schema order for IDPSSODescriptor: KeyDescriptor, SLO,
    # NameIDFormat, then SingleSignOnService -- keep this order or validators complain.
    kd = etree.SubElement(idp, _md("KeyDescriptor"), use="signing")
    ki = etree.SubElement(kd, _dsig("KeyInfo"))
    xd = etree.SubElement(ki, _dsig("X509Data"))
    etree.SubElement(xd, _dsig("X509Certificate")).text = cert_body(cert_pem)

    etree.SubElement(idp, _md("SingleLogoutService"), Binding=BIND_REDIRECT, Location=slo_url)
    etree.SubElement(idp, _md("NameIDFormat")).text = NAMEID_EMAIL

    etree.SubElement(idp, _md("SingleSignOnService"), Binding=BIND_REDIRECT, Location=sso_url)
    etree.SubElement(idp, _md("SingleSignOnService"), Binding=BIND_POST, Location=sso_url)

    return etree.tostring(ed, pretty_print=True, xml_declaration=True, encoding="utf-8")
