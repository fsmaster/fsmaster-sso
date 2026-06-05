# fsmaster SSO — a hand-built SAML 2.0 + OIDC Identity Provider

A small but real Identity Provider (IdP) speaking **two** SSO protocols —
**SAML 2.0** and **OpenID Connect (OIDC)** — written from scratch in Python to
learn how SSO actually works. It uses **no SSO/SAML/JWT library**: every part of
each protocol (decoding the request, building the SAML assertion / signing the
OIDC id_token, canonicalization, metadata/discovery) is written out by hand in
the [`saml/`](saml/) and [`oidc/`](oidc/) packages. It only leans on
general‑purpose primitives:

* **lxml** — XML parsing and *exclusive canonicalization* (C14N) for SAML,
* **cryptography** — RSA‑SHA256 (signs both the SAML XML signature and the OIDC
  JWT), and X.509 cert generation,
* Python stdlib `json` / `base64` for the JWT.

It runs live at **https://sso.example.com** and can sign a selected Google
Workspace **Organizational Unit (OU)** into Google via **either** SAML or OIDC.

Features: login, logout, self‑service password change, user management, SAML
Service Provider registration, OIDC client registration, and a signing‑
certificate / metadata admin screen.

---

## Table of contents

1. [SAML in five minutes](#1-saml-in-five-minutes)
2. [How this IdP is put together (file walkthrough)](#2-how-this-idp-is-put-together-file-walkthrough)
3. [The XML signature, step by step](#3-the-xml-signature-step-by-step)
4. [Run it locally](#4-run-it-locally)
5. [Deploy to a server — step by step](#5-deploy-to-a-server--step-by-step)
6. [TLS certificate + auto‑renewal](#6-tls-certificate--auto-renewal)
7. [Operating the IdP](#7-operating-the-idp)
8. [Configure Google Workspace (a selected OU)](#8-configure-google-workspace-a-selected-ou)
9. [Troubleshooting](#9-troubleshooting)
10. [Security notes & limitations](#10-security-notes--limitations)
11. [OpenID Connect (the second protocol)](#11-openid-connect-the-second-protocol)

---

## 1. SAML in five minutes

**SAML 2.0** is an XML protocol for *web SSO*. Three actors:

* **IdP (Identity Provider)** — proves *who the user is*. **This project.**
* **SP (Service Provider)** — the app the user wants in (here: Google Workspace).
* **User‑Agent** — the browser, which shuttles messages between SP and IdP.

The IdP never talks to the SP directly. Everything is carried by the browser as
URL parameters or auto‑submitting forms. Two messages matter:

* **`<AuthnRequest>`** — "please authenticate this user", sent SP → IdP.
* **`<Response>`** containing a signed **`<Assertion>`** — "here is who they are",
  sent IdP → SP. The signature is what makes the assertion trustworthy: the SP
  verifies it with the IdP's public certificate, which you registered ahead of
  time.

### SP‑initiated flow (the normal case — user starts at Gmail)

```
1. Browser → Google (SP):  user opens Gmail, not signed in
2. Google → Browser:       302 redirect to  https://sso.example.com/saml/sso?SAMLRequest=…&RelayState=…
                           (SAMLRequest = DEFLATE + base64 of an <AuthnRequest>)
3. Browser → IdP:          GET that URL. Not logged in → show /login.
4. User logs in at the IdP (username/email + password).
5. IdP → Browser:          an HTML page with a hidden form that auto-POSTs a
                           signed <Response> to Google's ACS URL.
6. Browser → Google (SP):  POST SAMLResponse. Google verifies the signature,
                           reads the email, and signs the user in.
```

### IdP‑initiated flow (user starts at the IdP dashboard)

Same, but there is no `<AuthnRequest>`: the IdP builds an *unsolicited*
`<Response>` and POSTs it to the SP. `RelayState` tells the SP where to land
(e.g. `https://mail.google.com/`). Endpoint: `/saml/sso/init?sp=<entityID>`.

### Bindings (how a message rides the browser)

* **HTTP‑Redirect** — message is DEFLATE‑compressed, base64'd, URL‑encoded into a
  query parameter. Used by Google for the `AuthnRequest`.
* **HTTP‑POST** — message is base64'd into a hidden form field and auto‑submitted.
  Used for the `Response` (it's too big for a URL and must carry a signature).

---

## 2. How this IdP is put together (file walkthrough)

```
sso-idp/
├── app.py                 Flask routes: web UI + SAML endpoints (the web glue)
├── config.py              all settings, overridable via environment variables
├── wsgi.py                gunicorn entry point (+ ProxyFix for nginx)
├── requirements.txt       Flask, gunicorn, lxml, cryptography
│
├── saml/                  ← the hand-written protocol core (no SAML library)
│   ├── utils.py           base64 / raw-DEFLATE, ID + timestamp generators
│   ├── xmldsig.py         enveloped XML signature: C14N, digest, SignedInfo, RSA
│   ├── authn_request.py   decode + parse the SP's <AuthnRequest> (XXE-safe)
│   ├── response.py        build the signed <Response>/<Assertion>
│   └── metadata.py        build IdP SAML metadata
│
├── store/                 ← persistence
│   ├── db.py              SQLite: users + service_providers, tiny query layer
│   └── passwords.py       PBKDF2-HMAC-SHA256 hashing (stdlib hashlib)
│
├── templates/             Jinja2 HTML (login, admin screens, auto-POST form, …)
├── static/style.css
│
├── scripts/
│   ├── gen_idp_cert.py    create the self-signed RSA signing key + cert (10y)
│   ├── init_db.py         create schema + seed the first admin
│   └── selftest.py        offline proof the signing path works (run anytime)
│
└── deploy/
    ├── sso-idp.service    systemd unit (gunicorn as www-data)
    └── nginx-sso.conf     nginx vhost (port 80; certbot adds 443)
```

**Mental model:** `saml/` knows nothing about Flask or HTTP; it just turns Python
values into signed XML and back. `app.py` is the web layer that owns sessions,
CSRF, login gating, and the SP registry, and calls into `saml/`. `store/` is the
database. This separation is deliberate — the interesting SSO logic is isolated
and readable.

### The data model (`store/db.py`)

* **`users`** — `email`, `username`, PBKDF2 `pw_hash`/`pw_salt`/`iters`, `is_admin`,
  `is_active`. The **email must equal the user's Google primary email** for
  Workspace SSO to match them.
* **`service_providers`** — each app that trusts us: `entity_id`, `acs_url`,
  `audience`, `nameid_format`, optional SP `x509_cert`. For Google, you paste in
  the Entity ID + ACS URL that Google generates for your SSO profile. Making the
  SP a database row (not hardcoded) is what lets the same IdP serve many SPs /
  OUs.

---

## 3. The XML signature, step by step

This is the part everyone finds fiddly, so [`saml/xmldsig.py`](saml/xmldsig.py)
is written to be read. We produce an **enveloped** signature (the `<ds:Signature>`
lives *inside* the element it signs), using **exclusive canonicalization** and
**RSA‑SHA256** — exactly what Google expects.

A verifier checks two things, so we must produce two things:

1. **The reference digest.** Take the `<Assertion>`, remove its `<ds:Signature>`
   child (the *enveloped‑signature transform*), canonicalize the result with
   exclusive C14N, SHA‑256 it. That hash goes in `<ds:DigestValue>`.
   *We compute it before inserting the signature, when there is no signature
   child yet — same bytes.*

2. **The signature over `<ds:SignedInfo>`.** Build `<ds:SignedInfo>` (it names the
   C14N method, the signature method, and contains the Reference + DigestValue),
   canonicalize it, and RSA‑SHA256‑sign that. The result goes in
   `<ds:SignatureValue>`. The cert goes in `<ds:KeyInfo>`.

Then we **insert** `<ds:Signature>` as the second child of `<Assertion>` (right
after `<saml:Issuer>`, where the SAML schema requires it).

> **Why exclusive C14N?** Canonicalization fixes a single byte‑exact form of the
> XML (attribute order, whitespace, namespace declarations) so both sides hash
> identically. The *exclusive* variant ignores namespace declarations the element
> doesn't actually use — which is what lets the assertion's hash stay stable even
> though it gets re‑homed inside a `<Response>` that declares namespaces in a
> different place. Without it, signatures break in transit.

`scripts/selftest.py` builds a signed response and independently (a) re‑verifies
the signature and (b) confirms tampering is detected. On the server we also
cross‑checked with **`xmlsec1`** (an unrelated C implementation) — genuine
assertion `OK, References 1/1`; tampered assertion rejected.

---

## 4. Run it locally

```bash
cd sso-idp
python -m venv venv
venv/Scripts/python -m pip install -r requirements.txt      # Windows
# source venv/bin/activate && pip install -r requirements.txt  # macOS/Linux

# Prove the signing path works (no server, no network):
venv/Scripts/python scripts/selftest.py

# Create the signing cert + the DB with a first admin (http/dev settings):
SSO_COOKIE_SECURE=0 venv/Scripts/python scripts/gen_idp_cert.py
SSO_COOKIE_SECURE=0 ADMIN_EMAIL=you@example.com ADMIN_PASSWORD=changeme \
    venv/Scripts/python scripts/init_db.py

# Run the dev server on http://127.0.0.1:8001
SSO_COOKIE_SECURE=0 SSO_BASE_URL=http://127.0.0.1:8001 venv/Scripts/python app.py
```

`SSO_COOKIE_SECURE=0` lets the session cookie work over plain HTTP locally; in
production it must be `1`.

---

## 5. Deploy to a server — step by step

Target used here: **Ubuntu 24.04, nginx, certbot, Python 3.12**, with DNS
`sso.example.com` already pointing at the box. Adjust the domain throughout.

### 5.1 Copy the code

```bash
# from your workstation
tar --exclude=venv --exclude=instance --exclude=__pycache__ -czf sso-idp.tar.gz -C sso-idp .
scp sso-idp.tar.gz root@YOUR_SERVER:/tmp/
ssh root@YOUR_SERVER 'mkdir -p /opt/sso-idp && tar -xzf /tmp/sso-idp.tar.gz -C /opt/sso-idp'
```

### 5.2 Virtualenv + dependencies

```bash
cd /opt/sso-idp
apt-get install -y python3-venv
python3 -m venv venv
./venv/bin/pip install --upgrade pip
./venv/bin/pip install -r requirements.txt
```

### 5.3 Secrets, signing cert, and database

```bash
cd /opt/sso-idp
mkdir -p instance

# Flask secret key (signs session cookies) -> environment file read by systemd
SECRET=$(./venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(48))')
cat > instance/sso.env <<EOF
SSO_BASE_URL=https://sso.example.com
SSO_SECRET_KEY=$SECRET
SSO_INSTANCE_DIR=/opt/sso-idp/instance
SSO_COOKIE_SECURE=1
EOF
chmod 600 instance/sso.env

# The SAML signing cert (self-signed, 10y) — NOT the TLS cert
./venv/bin/python scripts/gen_idp_cert.py

# Schema + first admin (use a strong password; change it after first login)
ADMIN_EMAIL=admin@example.com ADMIN_USERNAME=admin ADMIN_PASSWORD='CHANGE_ME' \
    ./venv/bin/python scripts/init_db.py

# The service runs as www-data, so it must own these files
chmod 600 instance/idp_key.pem
chown -R www-data:www-data /opt/sso-idp
```

### 5.4 systemd service (gunicorn)

```bash
cp /opt/sso-idp/deploy/sso-idp.service /etc/systemd/system/sso-idp.service
systemctl daemon-reload
systemctl enable --now sso-idp
systemctl status sso-idp --no-pager
curl -s http://127.0.0.1:8001/saml/metadata | head    # should be XML
```

### 5.5 nginx reverse proxy

```bash
cp /opt/sso-idp/deploy/nginx-sso.conf /etc/nginx/sites-available/sso-fsmaster
ln -sf /etc/nginx/sites-available/sso-fsmaster /etc/nginx/sites-enabled/sso-fsmaster
nginx -t && systemctl reload nginx
curl -s -o /dev/null -w '%{http_code}\n' http://sso.example.com/saml/metadata   # 200
```

Then get TLS (next section). After that, `https://sso.example.com/login` is live.

---

## 6. TLS certificate + auto‑renewal

Get a Let's Encrypt cert with the nginx plugin (it edits the vhost to add the
`443` block and an HTTP→HTTPS redirect):

```bash
certbot --nginx -d sso.example.com --non-interactive --agree-tos -m admin@example.com --redirect
```

Add HSTS (optional but recommended) inside the new `server { … listen 443 … }`
block, then reload:

```nginx
add_header Strict-Transport-Security "max-age=63072000" always;
```

**Auto‑renewal.** Ubuntu's certbot already installs a `certbot.timer` that renews
twice daily — so renewal is handled out of the box. This project *also* adds an
explicit cron drop‑in (as a belt‑and‑suspenders, and because it was a project
requirement):

```bash
# /etc/cron.d/sso-certbot-renew
17 3 * * * root certbot renew --quiet --deploy-hook "systemctl reload nginx"
```

Verify renewal works without touching the live cert:

```bash
certbot renew --dry-run
```

---

## 7. Operating the IdP

All admin screens are under the top nav once you log in as an admin.

* **Users** (`/admin/users`) — add users (remember: **email must equal the Google
  primary email**), reset passwords, enable/disable, grant/revoke admin, delete.
  The app refuses to remove the last admin or let you delete yourself.
* **Change password** (`/change-password`) — self‑service for any logged‑in user.
* **Service Providers** (`/admin/sps`) — register an SP by its Entity ID + ACS
  URL (+ optional audience / NameID format / SP cert). Disable or delete as
  needed. The SSO endpoint **only issues assertions to a registered, active SP**,
  so an attacker can't point the IdP at an arbitrary ACS.
* **Certificate** (`/admin/cert`) — view/download the IdP signing cert, see the
  exact endpoint URLs to hand an SP, and the metadata URL.

**Rotating the signing certificate** (e.g. before it expires):

```bash
cd /opt/sso-idp
sudo -u www-data ./venv/bin/python scripts/gen_idp_cert.py --force
systemctl restart sso-idp
# then re-upload the new cert to every SP (Google: add it as a second
# verification cert first, switch, then remove the old one — no downtime)
```

Endpoints reference:

| Purpose            | URL                                            |
|--------------------|------------------------------------------------|
| IdP Entity ID      | `https://sso.example.com/saml/metadata`       |
| Metadata (XML)     | `https://sso.example.com/saml/metadata`       |
| SSO (sign‑in)      | `https://sso.example.com/saml/sso`            |
| IdP‑initiated SSO  | `https://sso.example.com/saml/sso/init?sp=…`  |
| Sign‑out           | `https://sso.example.com/logout`              |
| Change password    | `https://sso.example.com/change-password`     |
| Signing cert (PEM) | `https://sso.example.com/saml/cert.pem`       |

---

## 8. Configure Google Workspace (a selected OU)

Google Workspace can route **only a chosen Organizational Unit** through a
third‑party IdP while everyone else keeps using Google passwords ("partial SSO").
You need **Super Admin** access to the Google Admin console.

> ⚠️ **Keep an escape hatch.** Super Admins always bypass SSO at
> `https://accounts.google.com` — so a misconfiguration can't lock you out. Do
> **not** put your Super Admin account in the OU you're switching to SSO, and keep
> a separate browser/incognito session signed in as Super Admin while you test.

### Step A — create the user in the IdP first

In `/admin/users`, add a user whose **email exactly matches** the Google primary
email of a test account in the target OU (e.g. `tester@example.com`). Give it a
password. This is the credential they'll type at `sso.example.com`.

### Step B — create a third‑party SSO profile in Google

1. Admin console → **Security → Authentication → SSO with third‑party IdP**.
2. Under **Third‑party SSO profiles**, click **Add SSO profile** (or **Manage**).
3. Tick **“Set up SSO with third‑party identity provider.”**
4. Fill in the IdP details from this IdP:
   * **IDP entity ID:** `https://sso.example.com/saml/metadata`
   * **Sign‑in page URL:** `https://sso.example.com/saml/sso`
   * **Sign‑out page URL:** `https://sso.example.com/logout`
   * **Change password URL:** `https://sso.example.com/change-password`
   * **Verification certificate:** upload the PEM from `/admin/cert`
     (or `https://sso.example.com/saml/cert.pem`).
5. Leave “Use a domain‑specific issuer” off unless you have a reason. **Save.**

### Step C — copy Google's SP details back into the IdP

Google shows an **SP details** section with values it generated **for this
profile**:

* **Entity ID** — e.g. `https://accounts.google.com/samlrp/01abc…`
* **ACS URL** — e.g. `https://accounts.google.com/samlrp/01abc…/acs`

In this IdP's `/admin/sps`, **Register Service Provider**:

* **Name:** `Google Workspace (<OU name>)`
* **Entity ID:** the Google Entity ID above
* **ACS URL:** the Google ACS URL above
* **Audience:** leave blank (defaults to the Entity ID)
* **NameID Format:** leave the default (`emailAddress`)

Save. The IdP will now mint assertions whose `Audience` = that Entity ID and
whose `Recipient` = that ACS URL — exactly what this profile expects.

### Step D — assign the profile to the selected OU

1. Same page → **Manage SSO profile assignments**.
2. Pick the **Organizational Unit** (or group) you want on SSO.
3. Choose **“Use a specific SSO profile”** → select the profile from Step B.
4. (Other OUs can stay on **“None”** / Google’s own login.) **Save.**

### Step E — test

1. In an incognito window, go to a Google service (e.g. `https://mail.google.com`)
   as the **test user** from the target OU.
2. Google should redirect you to `https://sso.example.com/saml/sso…`.
3. Log in with the IdP password. You should land back in Gmail, signed in.

If it works, widen the OU membership as you gain confidence.

---

## 9. Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| Google: *"app's response was not parsed"* or signature error | The verification cert in Google doesn't match the IdP signing cert. Re‑download from `/admin/cert` and re‑upload. Confirm the assertion verifies: `xmlsec1 --verify --pubkey-cert-pem instance/idp_cert.pem --id-attr:ID Assertion file.xml`. |
| Google: *"that account doesn't exist / can't sign in"* | The IdP user's **email ≠ Google primary email**, or the user isn't in the assigned OU. Emails are case‑sensitive. |
| Loops back to the login page | Session cookie not set: ensure `SSO_COOKIE_SECURE=1` **and** you're on HTTPS; ensure nginx passes `X-Forwarded-Proto $scheme` (it does in the provided vhost) so Flask knows the request is secure. |
| `Unknown or inactive Service Provider` | The `<Issuer>` in Google's `AuthnRequest` doesn't match any registered, active SP Entity ID. Copy Google's **Entity ID** exactly into `/admin/sps`. |
| Clock / `NotOnOrAfter` rejection | Server clock skew. Keep `systemd-timesyncd`/NTP on. The assertion allows a 30s skew and a 5‑minute window. |
| 502 from nginx | gunicorn down: `systemctl status sso-idp`, `journalctl -u sso-idp -n 50`. |
| Changed code but nothing updates | `systemctl restart sso-idp` (gunicorn caches the loaded app and the signing key). |

Useful logs: `journalctl -u sso-idp -f` (app), `/var/log/nginx/error.log`,
`/var/log/letsencrypt/letsencrypt.log`.

---

## 10. Security notes & limitations

**What's hardened:** HTTPS‑only + HSTS; `Secure`/`HttpOnly`/`SameSite=Lax`
cookies; per‑form CSRF tokens; session is cleared & re‑minted on login
(anti‑fixation); PBKDF2‑HMAC‑SHA256 (240k iterations, per‑user salt,
constant‑time compare); a simple per‑process login throttle; the signing key is
`0600` and owned by the service user; the `AuthnRequest` parser disables DTD/
entity loading (anti‑XXE); assertions are issued **only** to registered SPs.

**Deliberate MVP limitations** (sensible next steps, not shipped here):

* **Single Logout (SLO)** is local‑only: `/saml/slo` clears the IdP session but
  doesn't parse/answer a signed `<LogoutRequest>` with a `<LogoutResponse>`.
* **`AuthnRequest` signatures are not verified** (`WantAuthnRequestsSigned=false`).
  Google's redirect requests are typically unsigned; the assertion signature is
  what secures the exchange. Verifying inbound requests (per‑SP cert) is a good
  enhancement.
* **No assertion encryption** — fine over TLS for Google, but some SPs want
  `<EncryptedAssertion>`.
* The **login throttle is per gunicorn worker** (in‑memory). For real rate
  limiting use a shared store (Redis) or fail2ban on the nginx log.
* No automated `RelayState` allow‑listing for IdP‑initiated launches.

This is a learning‑grade IdP that genuinely interoperates with Google Workspace —
read the code in `saml/` and `oidc/`, it's the whole point.

---

## 11. OpenID Connect (the second protocol)

OIDC does the same job as SAML — prove who the user is to an app — but with JSON
and OAuth 2.0 instead of XML. Google Workspace added **custom OIDC SSO profiles**
(GA Nov 2025), so a chosen OU can sign in via OIDC instead of SAML.

### SAML vs OIDC, side by side

| | SAML 2.0 | OIDC |
|---|---|---|
| Role names | IdP ↔ SP | OpenID Provider (OP) ↔ Relying Party (RP) |
| The token | signed XML `<Assertion>` | signed JSON **id_token** (a JWT) |
| Signature | enveloped XML‑DSig, exclusive C14N, RS256 | JWS compact, RS256 |
| How keys are shared | X.509 cert in metadata | public key as a JWK at `/oidc/jwks` |
| How the RP finds endpoints | you paste URLs | discovery doc at `/.well-known/openid-configuration` |
| What Google needs | entity ID, SSO URL, cert | **Issuer URL, Client ID, Client secret** |

Both reuse the **same RSA key** here (the one `gen_idp_cert.py` made): SAML uses
the X.509 cert form, OIDC publishes the bare public key as a JWK.

### Files ([`oidc/`](oidc/))

```
oidc/
├── jwt.py        hand-written JWS: base64url(header).base64url(payload).base64url(sig),
│                 RS256 via cryptography; public_jwk() + RFC 7638 thumbprint (kid)
└── provider.py   discovery document, id_token claim assembly, token generation
```

Storage adds three tables ([store/db.py](store/db.py)): `oidc_clients` (RPs;
secret stored **Fernet‑encrypted** at rest, keyed off `SECRET_KEY`, so an admin
can read it back to paste into Google — unlike user passwords, which stay
hashed), `oidc_codes` (single‑use, 60 s), `oidc_tokens` (access tokens for
userinfo). Codes/tokens live in SQLite so they work across gunicorn workers.

### The Authorization Code flow, mapped to code

```
1. RP → /oidc/authorize?response_type=code&client_id=…&redirect_uri=…&scope=openid email&state=…&nonce=…
        → oidc_authorize(): validates client + redirect_uri (exact match), bounces to
          /login if needed, then issues a single-use ?code= back to redirect_uri.
2. RP → /oidc/token   (server-to-server, client_secret_basic or _post; no cookie, no CSRF)
        → oidc_token(): checks the secret, consumes the code, returns:
            id_token  = RS256 JWT (iss, sub=email, aud=client_id, exp, iat, nonce, email, …)
            access_token = opaque bearer
3. RP verifies the id_token signature using the JWK from /oidc/jwks (kid matches).
4. RP → /oidc/userinfo  with `Authorization: Bearer <access_token>` → {sub, email, …}
```

The id_token is built + signed in [oidc/provider.py](oidc/provider.py) →
[oidc/jwt.py](oidc/jwt.py) `sign_jwt()`. `scripts/selftest_oidc.py` verifies the
JWT, checks tamper detection, and validates the discovery doc + JWKS offline.

### OIDC endpoints

| Purpose | URL |
|---|---|
| Discovery | `https://sso.example.com/.well-known/openid-configuration` |
| JWKS (public keys) | `https://sso.example.com/oidc/jwks` |
| Authorization | `https://sso.example.com/oidc/authorize` |
| Token | `https://sso.example.com/oidc/token` |
| UserInfo | `https://sso.example.com/oidc/userinfo` |
| Issuer | `https://sso.example.com` |

### Operating: the `/admin/oidc` client card

Each client is **one card** with everything needed to connect it:

* **① Paste into Google** — read‑only copy fields: SSO profile name, Client ID,
  **Client secret** (viewable; stored *encrypted* at rest, not hashed, because an
  OAuth secret is a shared value you must read back), Issuer URL, Change‑password URL.
* **② Paste back from Google** — the **Redirect URI** field + **Save** (Google only
  reveals this *after* you save the profile, so it's a separate step).
* **Header actions:** **New secret** (rotate — the old one stops working),
  **Disable/Enable**, **Delete**.

Create a client with just a **Name** (leave the redirect URI empty — you add it in
step ② afterward). Each Google OIDC profile = one client; keep as many as you like.

### Configure Google Workspace (OIDC, a selected OU) — step by step

> ✅ Tested end‑to‑end. One round‑trip is unavoidable: Google generates its Redirect
> URI **only after you save the profile**, so you create the client → configure Google
> → bring Google's Redirect URI back to the client.

**A. On the IdP** (`https://sso.example.com`, signed in as an admin):
1. **OIDC → Create OIDC client**, give it a name (e.g. `Google Workspace (Eng OU)`).
2. **Users → Add user** whose **email equals the Google primary email** of a test
   account in the target OU; set a password.

**B. In the Google Admin console** (`admin.google.com`, Super Admin):
3. **Security → Authentication → SSO with third‑party IdP → Add OIDC profile**.
4. From the client card's **① Paste into Google**, copy in: **SSO profile name**,
   **Client ID**, **Client secret**, **Issuer URL** (`https://sso.example.com`), and
   optionally **Change‑password URL**. Google discovers its endpoints from the Issuer.
5. **Save.** Google now shows a **Redirect URI** like
   `https://accounts.google.com/oidcrp/<id>/cb` — that's *Google's* callback. **Copy it.**

**C. Back on the IdP:**
6. On the same client card, under **② Paste back from Google**, paste that Redirect
   URI and click **Save** (the ⚠ "no redirect URI" warning clears).

**D. Assign + test:**
7. Google **Manage SSO profile assignments** → assign the profile to the target **OU**
   (not the OU your Super Admin account is in).
8. In an incognito window, open `https://mail.google.com` as the test user → Google
   redirects to `sso.example.com` → sign in → you land in Gmail.

> **Escape hatch:** Super Admins always bypass SSO at `accounts.google.com`, so a
> misconfiguration can't lock you out.

### OIDC troubleshooting

| Symptom | Fix |
|---|---|
| `400 redirect_uri is not registered for this client` | Step C not done, or Google's Redirect URI changed. Paste the exact `…/oidcrp/<id>/cb` into the card's step ② and Save. |
| `400 Unknown or inactive client_id` | The Client ID in Google ≠ the card's, or the client is disabled. |
| `invalid_client` at the token step | Client‑secret mismatch — recopy it from the card, or **New secret** → update Google. |
| Google: "couldn't sign you in" / account mismatch | IdP user's **email ≠ Google primary email**, or the user isn't in the assigned OU. |
| Loops back to the IdP login page | Cookie not set — needs HTTPS + `SSO_COOKIE_SECURE=1` (the provided nginx vhost forwards `X‑Forwarded‑Proto`). |

### OIDC notes & limitations (MVP)

* **PKCE:** Google *sends* `code_challenge` (S256); this OP accepts the flow but does
  not yet *enforce* PKCE (acceptable for a confidential client that authenticates with
  a secret). Enforcing it is a sensible hardening step.
* **`login_hint`:** Google passes the user's email as `login_hint`; the IdP login form
  does not yet prefill from it.
* No refresh tokens; no front/back‑channel logout; access tokens are opaque and only
  back `/oidc/userinfo`. All reasonable next steps.
