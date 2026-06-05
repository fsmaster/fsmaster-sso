"""Password hashing -- PBKDF2-HMAC-SHA256 from the Python standard library.

No third-party password library: hashlib.pbkdf2_hmac does the work. Each
password gets a fresh 16-byte salt and we store the iteration count alongside
the hash so the cost can be raised later without invalidating old hashes.
Verification uses hmac.compare_digest for a constant-time comparison.
"""
import hashlib
import hmac
import os

ITERATIONS = 240_000
SALT_BYTES = 16


def hash_password(password: str, salt: bytes = None, iterations: int = ITERATIONS):
    """Return (derived_key, salt, iterations)."""
    if salt is None:
        salt = os.urandom(SALT_BYTES)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return dk, salt, iterations


def verify_password(password: str, stored_hash: bytes, salt: bytes, iterations: int) -> bool:
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(dk, stored_hash)
