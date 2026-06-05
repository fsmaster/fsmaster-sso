"""Gunicorn entry point: `gunicorn wsgi:app`.

ProxyFix tells Flask to trust the X-Forwarded-Proto / X-Forwarded-Host headers
set by nginx, so url_for() and the Secure-cookie logic know the real request is
HTTPS even though gunicorn itself speaks plain HTTP on 127.0.0.1.
"""
from werkzeug.middleware.proxy_fix import ProxyFix

from app import create_app

app = create_app()
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
