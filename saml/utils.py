"""Low-level helpers shared by the SAML modules.

Nothing here is SAML-specific magic; it is the encoding plumbing the SAML
bindings need: base64, the raw-DEFLATE used by the HTTP-Redirect binding, and
generators for the xsd:ID / xsd:dateTime values that appear all over SAML XML.
"""
import base64
import os
import zlib
from datetime import datetime, timezone, timedelta


def utcnow():
    """Timezone-aware 'now' in UTC."""
    return datetime.now(timezone.utc)


def saml_timestamp(dt=None):
    """Format a datetime as the xsd:dateTime SAML expects, e.g. 2026-06-04T20:00:00Z."""
    dt = dt or utcnow()
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def new_id(prefix="_"):
    """A SAML ID. Must be an XML NCName, so it may not start with a digit -> '_' prefix."""
    return prefix + os.urandom(20).hex()


def deflate_b64(data: bytes) -> str:
    """raw-DEFLATE then base64 -- the encoding used by the HTTP-Redirect binding."""
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15)  # -15 => raw stream, no zlib header
    out = compressor.compress(data) + compressor.flush()
    return base64.b64encode(out).decode("ascii")


def inflate_b64(s: str) -> bytes:
    """Inverse of deflate_b64: base64-decode then raw-INFLATE."""
    raw = base64.b64decode(s)
    return zlib.decompress(raw, -15)


def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64decode(s: str) -> bytes:
    return base64.b64decode(s)


__all__ = [
    "utcnow", "saml_timestamp", "new_id",
    "deflate_b64", "inflate_b64", "b64encode", "b64decode", "timedelta",
]
