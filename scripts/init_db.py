#!/usr/bin/env python3
"""Create the SQLite schema and seed the first admin user.

The first admin can be supplied non-interactively via environment variables
(useful for scripted deploys):

  ADMIN_EMAIL, ADMIN_USERNAME (default 'admin'), ADMIN_PASSWORD

Otherwise you are prompted. Running again is safe: it never re-seeds if any
user already exists.
"""
import getpass
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import Config        # noqa: E402
from store.db import Store       # noqa: E402


def main():
    cfg = Config()
    os.makedirs(cfg.INSTANCE_DIR, exist_ok=True)
    store = Store(cfg.DB_PATH, cfg.SECRET_KEY)
    store.init()
    print("Schema ready at", cfg.DB_PATH)

    if store.count_users() > 0:
        print("Users already exist; not seeding an admin.")
        return

    email = os.environ.get("ADMIN_EMAIL") or input("Admin email: ").strip()
    username = os.environ.get("ADMIN_USERNAME") or (input("Admin username [admin]: ").strip() or "admin")
    password = os.environ.get("ADMIN_PASSWORD") or getpass.getpass("Admin password: ")
    if not email or not password:
        print("ERROR: email and password are required.")
        sys.exit(1)
    store.create_user(email, username, password, is_admin=True)
    print("Created admin user '%s' <%s>." % (username, email))


if __name__ == "__main__":
    main()
