"""Configuration -- everything is overridable via environment variables so the
same code runs locally (http) and in production (https behind nginx).
"""
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INSTANCE_DIR = os.environ.get("SSO_INSTANCE_DIR", os.path.join(BASE_DIR, "instance"))


def _bool(name, default):
    return os.environ.get(name, "1" if default else "0") == "1"


class Config:
    BASE_URL = os.environ.get("SSO_BASE_URL", "https://sso.example.com").rstrip("/")
    SECRET_KEY = os.environ.get("SSO_SECRET_KEY", "dev-insecure-change-me")

    INSTANCE_DIR = INSTANCE_DIR
    DB_PATH = os.environ.get("SSO_DB_PATH", os.path.join(INSTANCE_DIR, "idp.db"))
    IDP_KEY_PATH = os.environ.get("SSO_IDP_KEY", os.path.join(INSTANCE_DIR, "idp_key.pem"))
    IDP_CERT_PATH = os.environ.get("SSO_IDP_CERT", os.path.join(INSTANCE_DIR, "idp_cert.pem"))

    # Cookie hardening. SECURE defaults on; set SSO_COOKIE_SECURE=0 for local http.
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"  # Lax is enough: Google redirects to us via top-level GET
    SESSION_COOKIE_SECURE = _bool("SSO_COOKIE_SECURE", True)
    PERMANENT_SESSION_LIFETIME = int(os.environ.get("SSO_SESSION_LIFETIME", 8 * 3600))

    # Derived SAML URLs (entityID == metadata URL, a common convention).
    @property
    def IDP_ENTITY_ID(self):
        return self.BASE_URL + "/saml/metadata"

    @property
    def SSO_URL(self):
        return self.BASE_URL + "/saml/sso"

    @property
    def SLO_URL(self):
        return self.BASE_URL + "/saml/slo"
