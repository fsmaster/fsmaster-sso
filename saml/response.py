"""Build a signed SAML <Response> carrying a single <Assertion>.

This is what we hand back to the SP (Google) after the user authenticates. The
field choices here are dictated by what Google Workspace requires:

  * NameID Format = emailAddress, value = the user's primary Google email.
  * AudienceRestriction/Audience = the SP's Entity ID.
  * SubjectConfirmationData/@Recipient = the SP's ACS URL (+ InResponseTo for
    SP-initiated flows).
  * Conditions with NotBefore / NotOnOrAfter (a short validity window).
  * The <Assertion> is signed (enveloped, exclusive C14N, RSA-SHA256).

We sign the Assertion (not the Response) -- the common, widely-accepted choice.
"""
from lxml import etree

from .utils import new_id, saml_timestamp, utcnow, timedelta
from .xmldsig import sign_element

SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
NAMEID_EMAIL = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
STATUS_SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
CONFIRM_BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
AUTHN_PASSWORD_PROTECTED = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"


def _p(tag):
    return "{%s}%s" % (SAMLP, tag)


def _a(tag):
    return "{%s}%s" % (SAML, tag)


def build_response(*, idp_entity_id, sp_entity_id, acs_url, user_email,
                   private_key, cert_pem, in_response_to=None,
                   nameid_format=NAMEID_EMAIL, validity_seconds=300,
                   skew_seconds=30, session_index=None):
    """Return (response_xml_bytes, response_id) for a signed SAML Response.

    `in_response_to` is the SP AuthnRequest ID for SP-initiated SSO, or None for
    IdP-initiated (unsolicited) SSO.
    """
    now = utcnow()
    not_before = now - timedelta(seconds=skew_seconds)
    not_on_or_after = now + timedelta(seconds=validity_seconds)
    response_id = new_id()
    assertion_id = new_id()
    session_index = session_index or new_id()

    response = etree.Element(_p("Response"), nsmap={"samlp": SAMLP, "saml": SAML})
    response.set("ID", response_id)
    response.set("Version", "2.0")
    response.set("IssueInstant", saml_timestamp(now))
    response.set("Destination", acs_url)
    if in_response_to:
        response.set("InResponseTo", in_response_to)

    etree.SubElement(response, _a("Issuer")).text = idp_entity_id

    status = etree.SubElement(response, _p("Status"))
    etree.SubElement(status, _p("StatusCode"), Value=STATUS_SUCCESS)

    # --- Assertion ---
    assertion = etree.SubElement(response, _a("Assertion"))
    assertion.set("ID", assertion_id)
    assertion.set("Version", "2.0")
    assertion.set("IssueInstant", saml_timestamp(now))
    etree.SubElement(assertion, _a("Issuer")).text = idp_entity_id

    subject = etree.SubElement(assertion, _a("Subject"))
    nameid = etree.SubElement(subject, _a("NameID"), Format=nameid_format)
    nameid.text = user_email
    confirmation = etree.SubElement(subject, _a("SubjectConfirmation"), Method=CONFIRM_BEARER)
    scd = etree.SubElement(confirmation, _a("SubjectConfirmationData"))
    scd.set("NotOnOrAfter", saml_timestamp(not_on_or_after))
    scd.set("Recipient", acs_url)
    if in_response_to:
        scd.set("InResponseTo", in_response_to)

    conditions = etree.SubElement(assertion, _a("Conditions"))
    conditions.set("NotBefore", saml_timestamp(not_before))
    conditions.set("NotOnOrAfter", saml_timestamp(not_on_or_after))
    audience_restriction = etree.SubElement(conditions, _a("AudienceRestriction"))
    etree.SubElement(audience_restriction, _a("Audience")).text = sp_entity_id

    authn = etree.SubElement(assertion, _a("AuthnStatement"))
    authn.set("AuthnInstant", saml_timestamp(now))
    authn.set("SessionIndex", session_index)
    authn_context = etree.SubElement(authn, _a("AuthnContext"))
    etree.SubElement(authn_context, _a("AuthnContextClassRef")).text = AUTHN_PASSWORD_PROTECTED

    # Sign the assertion. The <ds:Signature> goes right after <saml:Issuer>
    # (index 1), as the SAML schema requires.
    sign_element(assertion, assertion_id, private_key, cert_pem, insert_index=1)

    return etree.tostring(response, xml_declaration=False, encoding="utf-8"), response_id
