"""Enveloped XML Digital Signature -- written by hand, the interop-critical core.

We do NOT use a SAML/XML-DSig library. We only lean on two general-purpose
primitives: lxml for XML + canonicalization (exclusive C14N), and `cryptography`
for the raw RSA-SHA256 operation. Everything that makes this a *valid XML
signature* -- the SignedInfo, the digest, the transform chain, the placement of
the <ds:Signature> element -- is assembled here so you can see exactly how it
works.

How an enveloped signature is verified (so you understand what we must produce):
  1. Take the signed element (our <Assertion>), apply the *enveloped-signature*
     transform (remove the <ds:Signature> child), then exclusive-C14N it, then
     SHA-256 it. That hash must equal <ds:DigestValue>.
  2. Take <ds:SignedInfo>, exclusive-C14N it, and RSA-verify it against
     <ds:SignatureValue> using the public key in <ds:KeyInfo>.

So at signing time we do the same two things in reverse: hash the element
(while it has no Signature child yet), put that in DigestValue, then sign the
canonical SignedInfo. Exclusive C14N is what lets the assertion's hash stay
stable no matter where namespaces are declared in the surrounding <Response>.
"""
import base64
import hashlib

from lxml import etree
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

# --- Algorithm identifier URIs (from the XML-DSig spec) ---
DS = "http://www.w3.org/2000/09/xmldsig#"
NS_C14N_EXC = "http://www.w3.org/2001/10/xml-exc-c14n#"
NS_ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
NS_RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
NS_SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"


def _ds(tag):
    return "{%s}%s" % (DS, tag)


def _c14n(el) -> bytes:
    """Exclusive canonicalization of an element (and its subtree)."""
    return etree.tostring(el, method="c14n", exclusive=True, with_comments=False)


def cert_body(cert_pem: str) -> str:
    """The base64 body of a PEM cert with the BEGIN/END lines and whitespace stripped."""
    lines = [ln.strip() for ln in cert_pem.strip().splitlines() if "CERTIFICATE" not in ln]
    return "".join(lines)


def sign_element(element, ref_id, private_key, cert_pem, insert_index=1):
    """Sign `element` in place with an enveloped signature referencing `ref_id`.

    `element` must already carry an attribute  ID="<ref_id>"  (SAML uses the
    plain `ID` attribute, not xml:id). The <ds:Signature> is inserted at
    `insert_index` -- for a SAML <Assertion> that is 1, i.e. immediately after
    the mandatory <saml:Issuer>, which the SAML schema requires.
    """
    # --- 1. Digest the element while it has no Signature child yet. ---
    # That is exactly the result of the enveloped-signature transform, so the
    # verifier will recompute the same bytes.
    digest = hashlib.sha256(_c14n(element)).digest()
    digest_b64 = base64.b64encode(digest).decode("ascii")

    # --- 2. Build <ds:SignedInfo>. ---
    signed_info = etree.Element(_ds("SignedInfo"), nsmap={"ds": DS})
    etree.SubElement(signed_info, _ds("CanonicalizationMethod"), Algorithm=NS_C14N_EXC)
    etree.SubElement(signed_info, _ds("SignatureMethod"), Algorithm=NS_RSA_SHA256)
    ref = etree.SubElement(signed_info, _ds("Reference"), URI="#" + ref_id)
    transforms = etree.SubElement(ref, _ds("Transforms"))
    etree.SubElement(transforms, _ds("Transform"), Algorithm=NS_ENVELOPED)
    etree.SubElement(transforms, _ds("Transform"), Algorithm=NS_C14N_EXC)
    etree.SubElement(ref, _ds("DigestMethod"), Algorithm=NS_SHA256)
    etree.SubElement(ref, _ds("DigestValue")).text = digest_b64

    # --- 3. RSA-SHA256 over the canonical SignedInfo -> SignatureValue. ---
    signature_value = private_key.sign(
        _c14n(signed_info), padding.PKCS1v15(), hashes.SHA256()
    )
    signature_value_b64 = base64.b64encode(signature_value).decode("ascii")

    # --- 4. Assemble the full <ds:Signature> element. ---
    signature = etree.Element(_ds("Signature"), nsmap={"ds": DS})
    signature.append(signed_info)
    etree.SubElement(signature, _ds("SignatureValue")).text = signature_value_b64
    key_info = etree.SubElement(signature, _ds("KeyInfo"))
    x509_data = etree.SubElement(key_info, _ds("X509Data"))
    etree.SubElement(x509_data, _ds("X509Certificate")).text = cert_body(cert_pem)

    # --- 5. Envelope it: insert as a child of the element being signed. ---
    element.insert(insert_index, signature)
    return element


def verify_signature(element, public_key) -> bool:
    """Verify an enveloped signature -- used by the local self-test, not the request path.

    Mirrors step 1/2 in the module docstring: detach the <ds:Signature>, hash the
    rest, check it against DigestValue, then RSA-verify the canonical SignedInfo.
    """
    sig = element.find(_ds("Signature"))
    if sig is None:
        return False
    signed_info = sig.find(_ds("SignedInfo"))
    digest_value = sig.findtext(_ds("SignedInfo") + "/" + _ds("Reference") + "/" + _ds("DigestValue"))
    signature_value = sig.findtext(_ds("SignatureValue"))

    # Recompute the SignedInfo signature check first.
    try:
        public_key.verify(
            base64.b64decode(signature_value),
            _c14n(signed_info),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
    except Exception:
        return False

    # Recompute the reference digest: remove the signature, then C14N + SHA-256.
    element.remove(sig)
    recomputed = base64.b64encode(hashlib.sha256(_c14n(element)).digest()).decode("ascii")
    element.insert(1, sig)  # put it back so the caller's tree is unchanged
    return recomputed == digest_value
