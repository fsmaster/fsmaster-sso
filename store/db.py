"""SQLite store for users and registered Service Providers.

Deliberately tiny: one connection opened per call (fine for an IdP's low write
volume), `sqlite3.Row` so rows behave like dicts. Two tables:

  users              - who can authenticate / administer the IdP
  service_providers  - the SPs we will issue assertions to (e.g. a Google
                       Workspace SSO profile: its Entity ID + ACS URL)

The SP table is what makes the IdP reusable: Google generates an ACS URL and
Entity ID per SSO profile, and you paste those in here via the admin UI.
"""
import base64
import hashlib
import hmac
import secrets
import sqlite3
import time

from cryptography.fernet import Fernet, InvalidToken

from .passwords import hash_password, verify_password
from saml.utils import saml_timestamp

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  email      TEXT UNIQUE NOT NULL,
  username   TEXT UNIQUE NOT NULL,
  pw_hash    BLOB NOT NULL,
  pw_salt    BLOB NOT NULL,
  iters      INTEGER NOT NULL,
  is_admin   INTEGER NOT NULL DEFAULT 0,
  is_active  INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS service_providers (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  name          TEXT NOT NULL,
  entity_id     TEXT UNIQUE NOT NULL,
  acs_url       TEXT NOT NULL,
  nameid_format TEXT NOT NULL DEFAULT 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
  audience      TEXT,
  x509_cert     TEXT,
  active         INTEGER NOT NULL DEFAULT 1,
  created_at    TEXT NOT NULL
);

-- OIDC relying parties (e.g. a Google Workspace OIDC SSO profile). The client
-- secret is stored hashed (same PBKDF2 as user passwords) and shown only once.
CREATE TABLE IF NOT EXISTS oidc_clients (
  id                 INTEGER PRIMARY KEY AUTOINCREMENT,
  name               TEXT NOT NULL,
  client_id          TEXT UNIQUE NOT NULL,
  client_secret_hash BLOB NOT NULL,         -- legacy verify fallback
  secret_salt        BLOB NOT NULL,
  secret_iters       INTEGER NOT NULL,
  client_secret_enc  TEXT,                  -- Fernet-encrypted secret (so admin can read it back)
  redirect_uris      TEXT NOT NULL,         -- whitespace-separated exact-match list
  active             INTEGER NOT NULL DEFAULT 1,
  created_at         TEXT NOT NULL
);

-- Short-lived, single-use authorization codes. In SQLite (not memory) so they
-- work across multiple gunicorn workers.
CREATE TABLE IF NOT EXISTS oidc_codes (
  code         TEXT PRIMARY KEY,
  client_id    TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  user_id      INTEGER NOT NULL,
  nonce        TEXT,
  scope        TEXT,
  expires_at   INTEGER NOT NULL
);

-- Opaque access tokens for the userinfo endpoint.
CREATE TABLE IF NOT EXISTS oidc_tokens (
  access_token TEXT PRIMARY KEY,
  client_id    TEXT NOT NULL,
  user_id      INTEGER NOT NULL,
  scope        TEXT,
  expires_at   INTEGER NOT NULL
);
"""


class Store:
    def __init__(self, path, secret_key=None):
        self.path = path
        self._secret_key = secret_key   # used to derive the Fernet key for OIDC secrets
        self._fernet = None

    def _conn(self):
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        return conn

    # --- reversible encryption for OIDC client secrets (a *shared* secret the
    #     admin must read back, unlike user passwords which stay hashed). The
    #     Fernet key is derived from the app SECRET_KEY, so the ciphertext in the
    #     DB is useless on its own (e.g. in a leaked backup).
    def _box(self):
        if self._secret_key is None:
            return None
        if self._fernet is None:
            key = base64.urlsafe_b64encode(
                hashlib.sha256(b"oidc-secret::" + self._secret_key.encode()).digest())
            self._fernet = Fernet(key)
        return self._fernet

    def _enc(self, plaintext):
        box = self._box()
        return box.encrypt(plaintext.encode()).decode() if box else None

    def _dec(self, token):
        box = self._box()
        if box is None or not token:
            return None
        try:
            return box.decrypt(token.encode()).decode()
        except (InvalidToken, Exception):
            return None  # wrong key (e.g. SECRET_KEY rotated) -> treat as unreadable

    def init(self):
        with self._conn() as c:
            c.executescript(SCHEMA)
            # Migration: add the encrypted-secret column to pre-existing DBs.
            cols = [r[1] for r in c.execute("PRAGMA table_info(oidc_clients)")]
            if "client_secret_enc" not in cols:
                c.execute("ALTER TABLE oidc_clients ADD COLUMN client_secret_enc TEXT")

    # ----- users -----
    def count_users(self):
        with self._conn() as c:
            return c.execute("SELECT COUNT(*) FROM users").fetchone()[0]

    def create_user(self, email, username, password, is_admin=False):
        pw_hash, salt, iters = hash_password(password)
        with self._conn() as c:
            c.execute(
                "INSERT INTO users(email, username, pw_hash, pw_salt, iters, is_admin, is_active, created_at)"
                " VALUES(?,?,?,?,?,?,1,?)",
                (email.strip(), username.strip(), pw_hash, salt, iters,
                 1 if is_admin else 0, saml_timestamp()),
            )

    def get_user(self, login):
        """Look up by email OR username (login form accepts either)."""
        with self._conn() as c:
            return c.execute(
                "SELECT * FROM users WHERE email = ? OR username = ?", (login.strip(), login.strip())
            ).fetchone()

    def get_user_by_id(self, uid):
        with self._conn() as c:
            return c.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()

    def verify_login(self, login, password):
        row = self.get_user(login)
        if row is None or not row["is_active"]:
            return None
        if verify_password(password, row["pw_hash"], row["pw_salt"], row["iters"]):
            return row
        return None

    def set_password(self, uid, password):
        pw_hash, salt, iters = hash_password(password)
        with self._conn() as c:
            c.execute("UPDATE users SET pw_hash=?, pw_salt=?, iters=? WHERE id=?",
                      (pw_hash, salt, iters, uid))

    def list_users(self):
        with self._conn() as c:
            return c.execute(
                "SELECT id, email, username, is_admin, is_active, created_at FROM users ORDER BY id"
            ).fetchall()

    def set_active(self, uid, active):
        with self._conn() as c:
            c.execute("UPDATE users SET is_active=? WHERE id=?", (1 if active else 0, uid))

    def set_admin(self, uid, is_admin):
        with self._conn() as c:
            c.execute("UPDATE users SET is_admin=? WHERE id=?", (1 if is_admin else 0, uid))

    def delete_user(self, uid):
        with self._conn() as c:
            c.execute("DELETE FROM users WHERE id=?", (uid,))

    def count_admins(self):
        with self._conn() as c:
            return c.execute("SELECT COUNT(*) FROM users WHERE is_admin=1 AND is_active=1").fetchone()[0]

    # ----- service providers -----
    def create_sp(self, name, entity_id, acs_url, nameid_format=None, audience=None, x509_cert=None):
        with self._conn() as c:
            c.execute(
                "INSERT INTO service_providers(name, entity_id, acs_url, nameid_format, audience, x509_cert, active, created_at)"
                " VALUES(?,?,?,?,?,?,1,?)",
                (name.strip(), entity_id.strip(), acs_url.strip(),
                 nameid_format or "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
                 (audience.strip() if audience else None),
                 (x509_cert.strip() if x509_cert else None),
                 saml_timestamp()),
            )

    def get_sp_by_entity(self, entity_id):
        if not entity_id:
            return None
        with self._conn() as c:
            return c.execute("SELECT * FROM service_providers WHERE entity_id = ?",
                             (entity_id.strip(),)).fetchone()

    def get_sp_by_id(self, sp_id):
        with self._conn() as c:
            return c.execute("SELECT * FROM service_providers WHERE id = ?", (sp_id,)).fetchone()

    def list_sps(self):
        with self._conn() as c:
            return c.execute("SELECT * FROM service_providers ORDER BY id").fetchall()

    def set_sp_active(self, sp_id, active):
        with self._conn() as c:
            c.execute("UPDATE service_providers SET active=? WHERE id=?", (1 if active else 0, sp_id))

    def delete_sp(self, sp_id):
        with self._conn() as c:
            c.execute("DELETE FROM service_providers WHERE id=?", (sp_id,))

    # ----- OIDC clients -----
    def create_oidc_client(self, name, redirect_uris):
        """Create a client; return (client_id, client_secret) with the secret in
        plaintext exactly once (only its hash is stored)."""
        client_id = "fsm-" + secrets.token_hex(8)
        secret = secrets.token_urlsafe(32)
        h, salt, iters = hash_password(secret)
        with self._conn() as c:
            c.execute(
                "INSERT INTO oidc_clients(name, client_id, client_secret_hash, secret_salt,"
                " secret_iters, client_secret_enc, redirect_uris, active, created_at) VALUES(?,?,?,?,?,?,?,1,?)",
                (name.strip(), client_id, h, salt, iters, self._enc(secret),
                 redirect_uris.strip(), saml_timestamp()),
            )
        return client_id, secret

    def get_oidc_client(self, client_id):
        if not client_id:
            return None
        with self._conn() as c:
            return c.execute("SELECT * FROM oidc_clients WHERE client_id = ?",
                             (client_id.strip(),)).fetchone()

    def verify_client_secret(self, client_id, secret):
        row = self.get_oidc_client(client_id)
        if row is None or not row["active"] or not secret:
            return False
        enc = row["client_secret_enc"] if "client_secret_enc" in row.keys() else None
        if enc:
            stored = self._dec(enc)
            return stored is not None and hmac.compare_digest(stored, secret)
        # Legacy client created before encryption was added -> verify the hash.
        return verify_password(secret, row["client_secret_hash"], row["secret_salt"], row["secret_iters"])

    def get_oidc_secret(self, cid):
        """Decrypt and return a client's current secret for the admin UI, or None
        (legacy client with no stored secret, or SECRET_KEY changed)."""
        with self._conn() as c:
            row = c.execute("SELECT client_secret_enc FROM oidc_clients WHERE id=?", (cid,)).fetchone()
        if row is None or "client_secret_enc" not in row.keys():
            return None
        return self._dec(row["client_secret_enc"])

    def list_oidc_clients(self):
        with self._conn() as c:
            return c.execute("SELECT * FROM oidc_clients ORDER BY id").fetchall()

    def set_oidc_client_active(self, cid, active):
        with self._conn() as c:
            c.execute("UPDATE oidc_clients SET active=? WHERE id=?", (1 if active else 0, cid))

    def delete_oidc_client(self, cid):
        with self._conn() as c:
            c.execute("DELETE FROM oidc_clients WHERE id=?", (cid,))

    def update_oidc_redirect_uris(self, cid, redirect_uris):
        """Replace a client's redirect URIs (Google reveals its callback only
        after the profile is created, so this must be editable after creation)."""
        with self._conn() as c:
            c.execute("UPDATE oidc_clients SET redirect_uris=? WHERE id=?",
                      (redirect_uris.strip(), cid))

    def regenerate_oidc_secret(self, cid):
        """Issue a fresh secret for an existing client (the old one stops working).
        Only the hash is stored, so the plaintext is returned once. Returns
        (client_id, new_secret)."""
        secret = secrets.token_urlsafe(32)
        h, salt, iters = hash_password(secret)
        with self._conn() as c:
            c.execute("UPDATE oidc_clients SET client_secret_hash=?, secret_salt=?, secret_iters=?,"
                      " client_secret_enc=? WHERE id=?", (h, salt, iters, self._enc(secret), cid))
            row = c.execute("SELECT client_id FROM oidc_clients WHERE id=?", (cid,)).fetchone()
        return (row["client_id"] if row else None), secret

    # ----- OIDC authorization codes (single-use, short TTL) -----
    def save_code(self, code, client_id, redirect_uri, user_id, nonce, scope, expires_at):
        with self._conn() as c:
            c.execute(
                "INSERT INTO oidc_codes(code, client_id, redirect_uri, user_id, nonce, scope, expires_at)"
                " VALUES(?,?,?,?,?,?,?)",
                (code, client_id, redirect_uri, user_id, nonce, scope, int(expires_at)),
            )

    def consume_code(self, code):
        """Fetch and delete a code in one shot (single-use). Returns the row or None."""
        if not code:
            return None
        with self._conn() as c:
            row = c.execute("SELECT * FROM oidc_codes WHERE code = ?", (code,)).fetchone()
            c.execute("DELETE FROM oidc_codes WHERE code = ?", (code,))
            c.execute("DELETE FROM oidc_codes WHERE expires_at < ?", (int(time.time()),))
        return row

    # ----- OIDC access tokens -----
    def save_token(self, access_token, client_id, user_id, scope, expires_at):
        with self._conn() as c:
            c.execute(
                "INSERT INTO oidc_tokens(access_token, client_id, user_id, scope, expires_at)"
                " VALUES(?,?,?,?,?)",
                (access_token, client_id, user_id, scope, int(expires_at)),
            )

    def get_token(self, access_token):
        """Return a non-expired token row, or None."""
        if not access_token:
            return None
        with self._conn() as c:
            row = c.execute("SELECT * FROM oidc_tokens WHERE access_token = ?",
                            (access_token,)).fetchone()
            c.execute("DELETE FROM oidc_tokens WHERE expires_at < ?", (int(time.time()),))
        if row is None or row["expires_at"] < time.time():
            return None
        return row
