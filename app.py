"""Flask application for the hand-built SAML 2.0 Identity Provider.

Routes, grouped:

  Web UI        /                 dashboard (logged-in: launch SPs, links)
                /login            username|email + password
                /logout           clear IdP session
                /change-password  self-service password change

  Admin         /admin/users      list / add / enable / disable / delete users, reset pw
                /admin/sps        register / toggle / delete Service Providers
                /admin/cert       view + download the IdP signing cert and metadata

  SAML          /saml/metadata    IdP metadata (XML)
                /saml/sso         SP-initiated SSO (HTTP-Redirect GET + HTTP-POST)
                /saml/sso/init    IdP-initiated (unsolicited) SSO
                /saml/slo         logout endpoint

The SAML heavy lifting lives in the `saml` package; this file is the web glue:
sessions, CSRF, auth gating, and turning a logged-in user + a registered SP into
an auto-submitting HTML form that POSTs the signed assertion to the SP's ACS.
"""
import base64
import functools
import hmac
import os
import time
from urllib.parse import urlencode, unquote

from flask import (Flask, abort, flash, jsonify, make_response, redirect, render_template,
                   request, session, url_for, Response)
from cryptography.hazmat.primitives import serialization

from config import Config
from store.db import Store
from saml.metadata import build_metadata
from saml.authn_request import parse_authn_request
from saml.response import build_response
from saml.utils import b64encode
from oidc.jwt import public_jwk, jwk_thumbprint
from oidc.provider import discovery_document, new_token, build_id_token, userinfo_claims

# Simple per-process login throttle: ip -> [timestamps of recent failures].
_FAILED = {}
_MAX_FAILS = 8
_FAIL_WINDOW = 300  # seconds


def create_app(config_object=None):
    app = Flask(__name__)
    cfg = config_object or Config()
    app.config.from_object(cfg)
    app.config["CFG"] = cfg
    app.secret_key = cfg.SECRET_KEY
    os.makedirs(cfg.INSTANCE_DIR, exist_ok=True)

    store = Store(cfg.DB_PATH, cfg.SECRET_KEY)

    # ---------- helpers ----------
    def private_key():
        pk = app.config.get("_IDP_PRIVATE_KEY")
        if pk is None:
            with open(cfg.IDP_KEY_PATH, "rb") as f:
                pk = serialization.load_pem_private_key(f.read(), password=None)
            app.config["_IDP_PRIVATE_KEY"] = pk
        return pk

    def cert_pem():
        c = app.config.get("_IDP_CERT_PEM")
        if c is None:
            with open(cfg.IDP_CERT_PATH, "r") as f:
                c = f.read()
            app.config["_IDP_CERT_PEM"] = c
        return c

    # OIDC reuses the same RSA key as SAML. The public key + its RFC 7638
    # thumbprint (kid) are derived once and cached.
    def public_key():
        return private_key().public_key()

    def oidc_kid():
        kid = app.config.get("_OIDC_KID")
        if kid is None:
            kid = jwk_thumbprint(public_key())
            app.config["_OIDC_KID"] = kid
        return kid

    def client_credentials():
        """Extract (client_id, client_secret) from a token request: HTTP Basic or POST body."""
        auth = request.headers.get("Authorization", "")
        if auth.startswith("Basic "):
            try:
                raw = base64.b64decode(auth[6:]).decode("utf-8")
                cid, _, secret = raw.partition(":")
                return unquote(cid), unquote(secret)   # client_secret_basic per RFC 6749 §2.3.1
            except Exception:
                return None, None
        return request.form.get("client_id"), request.form.get("client_secret")

    def current_user():
        uid = session.get("uid")
        return store.get_user_by_id(uid) if uid else None

    def csrf_token():
        if "csrf_token" not in session:
            session["csrf_token"] = os.urandom(16).hex()
        return session["csrf_token"]

    def check_csrf():
        sent = request.form.get("csrf_token", "")
        good = session.get("csrf_token", "")
        if not good or not hmac.compare_digest(sent, good):
            abort(400, "CSRF token missing or invalid")

    def login_required(view):
        @functools.wraps(view)
        def wrapped(*a, **kw):
            if not current_user():
                return redirect(url_for("login", next=request.full_path))
            return view(*a, **kw)
        return wrapped

    def admin_required(view):
        @functools.wraps(view)
        def wrapped(*a, **kw):
            u = current_user()
            if not u:
                return redirect(url_for("login", next=request.full_path))
            if not u["is_admin"]:
                abort(403)
            return view(*a, **kw)
        return wrapped

    @app.context_processor
    def inject():
        return {"current_user": current_user(), "csrf_token": csrf_token, "cfg": cfg}

    # ---------- SAML processing core ----------
    def issue_assertion(sp, user, in_response_to, relay_state):
        """Build the signed Response for `user` -> `sp` and render the auto-POST form."""
        acs = sp["acs_url"]
        audience = sp["audience"] or sp["entity_id"]
        xml, _ = build_response(
            idp_entity_id=cfg.IDP_ENTITY_ID,
            sp_entity_id=audience,
            acs_url=acs,
            user_email=user["email"],
            in_response_to=in_response_to,
            private_key=private_key(),
            cert_pem=cert_pem(),
            nameid_format=sp["nameid_format"],
        )
        return render_template("autopost.html", acs=acs,
                               saml_response=b64encode(xml), relay_state=relay_state)

    def process_sso(saml_request, relay_state, binding):
        """Decode the AuthnRequest, match a registered SP, and issue an assertion.

        The caller guarantees a user is logged in.
        """
        try:
            req = parse_authn_request(saml_request, binding)
        except Exception as e:
            abort(400, "Malformed AuthnRequest: %s" % e)
        sp = store.get_sp_by_entity(req.issuer)
        if sp is None or not sp["active"]:
            abort(400, "Unknown or inactive Service Provider: %s" % req.issuer)
        return issue_assertion(sp, current_user(), req.id, relay_state)

    # ---------- web UI ----------
    @app.route("/")
    def index():
        if not current_user():
            return redirect(url_for("login"))
        return render_template("index.html", sps=store.list_sps())

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            check_csrf()
            ip = request.remote_addr or "?"
            recent = [t for t in _FAILED.get(ip, []) if time.time() - t < _FAIL_WINDOW]
            if len(recent) >= _MAX_FAILS:
                flash("Too many failed attempts. Try again later.", "error")
                return render_template("login.html"), 429
            user = store.verify_login(request.form.get("login", ""),
                                      request.form.get("password", ""))
            if user is None:
                recent.append(time.time())
                _FAILED[ip] = recent
                flash("Invalid credentials.", "error")
                return render_template("login.html"), 401
            _FAILED.pop(ip, None)
            # Grab any in-flight SSO request BEFORE clearing the session (clearing
            # defends against session fixation, but would otherwise drop it).
            pending = session.get("pending_saml")
            session.clear()
            session["uid"] = user["id"]
            csrf_token()  # mint a fresh CSRF token for the new session

            # If a SAML SP bounced the user here mid-SSO, resume it now.
            if pending:
                return process_sso(pending["req"], pending.get("relay"), pending["binding"])
            # Otherwise honour ?next= (used by OIDC /authorize and login_required).
            # Only allow a local path, never an absolute/protocol-relative URL,
            # so `next` can't be turned into an open redirect.
            nxt = request.form.get("next") or ""
            if not nxt.startswith("/") or nxt.startswith("//"):
                nxt = url_for("index")
            return redirect(nxt)
        return render_template("login.html")

    @app.route("/logout")
    def logout():
        session.clear()
        return render_template("logged_out.html")

    @app.route("/change-password", methods=["GET", "POST"])
    @login_required
    def change_password():
        if request.method == "POST":
            check_csrf()
            u = current_user()
            old = request.form.get("old_password", "")
            new = request.form.get("new_password", "")
            confirm = request.form.get("confirm_password", "")
            if store.verify_login(u["username"], old) is None:
                flash("Current password is incorrect.", "error")
            elif len(new) < 8:
                flash("New password must be at least 8 characters.", "error")
            elif new != confirm:
                flash("New passwords do not match.", "error")
            else:
                store.set_password(u["id"], new)
                flash("Password changed.", "ok")
                return redirect(url_for("index"))
        return render_template("change_password.html")

    # ---------- admin: users ----------
    @app.route("/admin/users", methods=["GET", "POST"])
    @admin_required
    def admin_users():
        if request.method == "POST":
            check_csrf()
            action = request.form.get("action")
            if action == "create":
                try:
                    store.create_user(
                        request.form["email"], request.form["username"],
                        request.form["password"],
                        is_admin=bool(request.form.get("is_admin")),
                    )
                    flash("User created.", "ok")
                except Exception as e:
                    flash("Could not create user: %s" % e, "error")
            else:
                uid = int(request.form["uid"])
                me = current_user()
                if action == "disable":
                    store.set_active(uid, False)
                elif action == "enable":
                    store.set_active(uid, True)
                elif action == "make_admin":
                    store.set_admin(uid, True)
                elif action == "revoke_admin":
                    if store.count_admins() <= 1 and uid == me["id"]:
                        flash("Refusing to remove the last admin.", "error")
                    else:
                        store.set_admin(uid, False)
                elif action == "reset_pw":
                    store.set_password(uid, request.form["password"])
                    flash("Password reset.", "ok")
                elif action == "delete":
                    if uid == me["id"]:
                        flash("You cannot delete your own account.", "error")
                    else:
                        store.delete_user(uid)
            return redirect(url_for("admin_users"))
        return render_template("admin_users.html", users=store.list_users())

    # ---------- admin: service providers ----------
    @app.route("/admin/sps", methods=["GET", "POST"])
    @admin_required
    def admin_sps():
        if request.method == "POST":
            check_csrf()
            action = request.form.get("action")
            if action == "create":
                try:
                    store.create_sp(
                        name=request.form["name"],
                        entity_id=request.form["entity_id"],
                        acs_url=request.form["acs_url"],
                        nameid_format=request.form.get("nameid_format") or None,
                        audience=request.form.get("audience") or None,
                        x509_cert=request.form.get("x509_cert") or None,
                    )
                    flash("Service Provider registered.", "ok")
                except Exception as e:
                    flash("Could not register SP: %s" % e, "error")
            else:
                sp_id = int(request.form["sp_id"])
                if action == "delete":
                    store.delete_sp(sp_id)
                elif action == "disable":
                    store.set_sp_active(sp_id, False)
                elif action == "enable":
                    store.set_sp_active(sp_id, True)
            return redirect(url_for("admin_sps"))
        return render_template("admin_sps.html", sps=store.list_sps())

    # ---------- admin: signing certificate ----------
    @app.route("/admin/cert")
    @admin_required
    def admin_cert():
        return render_template("admin_cert.html", cert=cert_pem(),
                               metadata_url=cfg.IDP_ENTITY_ID)

    @app.route("/saml/cert.pem")
    def download_cert():
        return Response(cert_pem(), mimetype="application/x-pem-file",
                        headers={"Content-Disposition": "attachment; filename=sso-fsmaster-idp.pem"})

    # ---------- public connection doc ----------
    @app.route("/google")
    def google_doc():
        # Unauthenticated, on purpose: every value here is public-by-design
        # (entity ID, endpoint URLs, public signing cert). No internals, no
        # account data. Hand this URL to whoever configures the Google console.
        return render_template("google.html")

    # ---------- admin: OIDC clients ----------
    @app.route("/admin/oidc", methods=["GET", "POST"])
    @admin_required
    def admin_oidc():
        new_secret = None  # (client_id, secret) shown exactly once after creation
        if request.method == "POST":
            check_csrf()
            action = request.form.get("action")
            if action == "create":
                try:
                    cid, secret = store.create_oidc_client(
                        request.form["name"], request.form.get("redirect_uris", ""))
                    new_secret = (cid, secret)
                    flash("Client created. Its secret is shown below and stays viewable here.", "ok")
                except Exception as e:
                    flash("Could not create client: %s" % e, "error")
            else:
                cl_id = int(request.form["cid"])
                if action == "delete":
                    store.delete_oidc_client(cl_id)
                elif action == "disable":
                    store.set_oidc_client_active(cl_id, False)
                elif action == "enable":
                    store.set_oidc_client_active(cl_id, True)
                elif action == "update_uris":
                    store.update_oidc_redirect_uris(cl_id, request.form.get("redirect_uris", ""))
                    flash("Redirect URIs updated.", "ok")
                elif action == "regenerate":
                    cid_str, secret = store.regenerate_oidc_secret(cl_id)
                    new_secret = (cid_str, secret)
                    flash("New secret generated. The previous secret no longer works — update Google.", "ok")
            # Redirect on plain actions; render in place when we just revealed a secret.
            if new_secret is None:
                return redirect(url_for("admin_oidc"))
        clients = store.list_oidc_clients()
        resp = make_response(render_template(
            "admin_oidc.html", clients=clients, new_secret=new_secret, issuer=cfg.BASE_URL,
            client_secrets={c["id"]: store.get_oidc_secret(c["id"]) for c in clients}))
        resp.headers["Cache-Control"] = "no-store"   # page contains live secrets
        return resp

    # ---------- OIDC endpoints ----------
    @app.route("/.well-known/openid-configuration")
    def oidc_discovery():
        # Google reads this from the Issuer URL to discover our endpoints.
        return jsonify(discovery_document(cfg.BASE_URL))

    @app.route("/oidc/jwks")
    def oidc_jwks():
        # The public key the RP uses to verify our id_token signatures.
        return jsonify({"keys": [public_jwk(public_key(), oidc_kid())]})

    def _oidc_redirect(redirect_uri, params):
        sep = "&" if "?" in redirect_uri else "?"
        return redirect(redirect_uri + sep + urlencode(params))

    def _err(code, state):
        params = {"error": code}
        if state:
            params["state"] = state
        return params

    @app.route("/oidc/authorize")
    def oidc_authorize():
        client_id = request.args.get("client_id", "")
        redirect_uri = request.args.get("redirect_uri", "")
        response_type = request.args.get("response_type", "")
        scope = request.args.get("scope", "")
        state = request.args.get("state")
        nonce = request.args.get("nonce")

        # Validate client + redirect_uri BEFORE trusting redirect_uri for anything.
        client = store.get_oidc_client(client_id)
        if client is None or not client["active"]:
            abort(400, "Unknown or inactive client_id")
        if redirect_uri not in client["redirect_uris"].split():
            abort(400, "redirect_uri is not registered for this client")

        # From here, protocol errors go back to the (now-trusted) redirect_uri.
        if response_type != "code":
            return _oidc_redirect(redirect_uri, _err("unsupported_response_type", state))
        if "openid" not in scope.split():
            return _oidc_redirect(redirect_uri, _err("invalid_scope", state))

        if not current_user():
            # Authenticate first, then resume via ?next= (login guards it to a local path).
            return redirect(url_for("login", next=request.full_path))

        code = new_token(24)
        store.save_code(code, client_id, redirect_uri, current_user()["id"],
                        nonce, scope, time.time() + 60)
        params = {"code": code}
        if state:
            params["state"] = state
        return _oidc_redirect(redirect_uri, params)

    @app.route("/oidc/token", methods=["POST"])
    def oidc_token():
        # Machine-to-machine call from the RP: client-secret auth, no CSRF, no cookie.
        client_id, client_secret = client_credentials()
        if not client_id or not store.verify_client_secret(client_id, client_secret):
            return jsonify({"error": "invalid_client"}), 401
        if request.form.get("grant_type") != "authorization_code":
            return jsonify({"error": "unsupported_grant_type"}), 400

        row = store.consume_code(request.form.get("code", ""))
        if (row is None or row["client_id"] != client_id
                or row["redirect_uri"] != request.form.get("redirect_uri", "")
                or row["expires_at"] < time.time()):
            return jsonify({"error": "invalid_grant"}), 400
        user = store.get_user_by_id(row["user_id"])
        if user is None or not user["is_active"]:
            return jsonify({"error": "invalid_grant"}), 400

        access_token = new_token(32)
        store.save_token(access_token, client_id, user["id"], row["scope"], time.time() + 3600)
        id_token = build_id_token(issuer=cfg.BASE_URL, client_id=client_id, user=user,
                                  nonce=row["nonce"], private_key=private_key(),
                                  kid=oidc_kid(), scope=row["scope"] or "")
        resp = jsonify({"access_token": access_token, "token_type": "Bearer",
                        "expires_in": 3600, "id_token": id_token, "scope": row["scope"]})
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Pragma"] = "no-cache"
        return resp

    @app.route("/oidc/userinfo", methods=["GET", "POST"])
    def oidc_userinfo():
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return jsonify({"error": "invalid_token"}), 401
        row = store.get_token(auth[7:])
        if row is None:
            return jsonify({"error": "invalid_token"}), 401
        user = store.get_user_by_id(row["user_id"])
        if user is None or not user["is_active"]:
            return jsonify({"error": "invalid_token"}), 401
        return jsonify(userinfo_claims(user, row["scope"] or ""))

    # ---------- SAML endpoints ----------
    @app.route("/saml/metadata")
    def metadata():
        xml = build_metadata(cfg.IDP_ENTITY_ID, cfg.SSO_URL, cfg.SLO_URL, cert_pem())
        return Response(xml, mimetype="application/samlmetadata+xml")

    @app.route("/saml/sso", methods=["GET", "POST"])
    def saml_sso():
        if request.method == "POST":
            saml_request = request.form.get("SAMLRequest")
            relay_state = request.form.get("RelayState")
            binding = "post"
        else:
            saml_request = request.args.get("SAMLRequest")
            relay_state = request.args.get("RelayState")
            binding = "redirect"
        if not saml_request:
            abort(400, "Missing SAMLRequest")

        if not current_user():
            # Stash the request and make the user authenticate first.
            session["pending_saml"] = {"req": saml_request, "relay": relay_state, "binding": binding}
            return redirect(url_for("login"))
        return process_sso(saml_request, relay_state, binding)

    @app.route("/saml/sso/init")
    @login_required
    def saml_sso_init():
        """IdP-initiated SSO: log in here, then land in the SP (e.g. Gmail).

        ?sp=<entityID>  selects the registered SP; RelayState is optional and for
        Google is typically a target URL like https://mail.google.com/.
        """
        sp = store.get_sp_by_entity(request.args.get("sp", ""))
        if sp is None or not sp["active"]:
            abort(404, "Unknown Service Provider")
        return issue_assertion(sp, current_user(), None, request.args.get("RelayState"))

    @app.route("/saml/slo", methods=["GET", "POST"])
    def saml_slo():
        # MVP single logout: clear the local IdP session. (Parsing/answering a
        # signed <LogoutRequest> with a <LogoutResponse> is left as an extension.)
        session.clear()
        return render_template("logged_out.html")

    # ---------- errors ----------
    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(429)
    def handle_error(e):
        return render_template("error.html", error=e), getattr(e, "code", 400)

    return app


if __name__ == "__main__":
    # Local dev: `python app.py`  (use SSO_COOKIE_SECURE=0 over http)
    create_app().run(host="127.0.0.1", port=8001, debug=True)
