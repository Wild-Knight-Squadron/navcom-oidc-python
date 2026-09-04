# Sign in with NAVCOM — Python

Let a player sign into your app with their NAVCOM account. You get a stable `sub` and, if they share it, their verified RSI handle.

This client talks to **Authorization Code + PKCE S256** only. It will not request a client-credentials token. Default scopes: `openid profile rsi.profile`.

## 5-minute path (layman)

1. Read [navcom.ai/developers](https://navcom.ai/developers). You do **not** need an account to read the guide.
2. Log in only to mint a `client_id`. Register the app, add a redirect URI (`https://…` or `http://127.0.0.1/…`).
3. Clone this repo and install:

   ```bash
   git clone https://github.com/Wild-Knight-Squadron/navcom-oidc-python.git
   cd navcom-oidc-python
   pip install .
   ```

4. Send the player to NAVCOM. They come back with a one-time code. You trade that code for tokens (PKCE S256 is automatic).
5. Call `/oauth/v1/me` and print `sub` + `rsi_handle`.

```python
from navcom_oidc import NavcomOIDC

client = NavcomOIDC(
    "YOUR_CLIENT_ID",
    redirect_uri="http://127.0.0.1:8000/callback",
    sandbox=True,  # id-dev.navcom.ai — throwaway accounts
)
url, verifier = client.authorization_url(state="unguessable")
# send the browser to url; keep verifier in the session

tokens = client.exchange_code(code, verifier)
me = client.me(tokens["access_token"])
print(me["sub"], me.get("rsi_handle"))
```

Production: `https://navcom.ai`  
Sandbox: `https://id-dev.navcom.ai` (origin TLS may return 526 until the P4 cert lands; still the documented sandbox issuer)  
Guide: [navcom.ai/developers](https://navcom.ai/developers)

Do not npm/PyPI-publish a secret. Do not request `client_credentials`.

## For implementers

- Discovery: `GET {issuer}/.well-known/openid-configuration`
- Authorize always includes `code_challenge_method=S256` (plain PKCE is rejected)
- Token grants: `authorization_code`, `refresh_token` (rotation — store the new refresh token)
- `userinfo()` → `GET /oauth/userinfo`
- `me()` → `GET /oauth/v1/me`
- Default scope list: `openid profile rsi.profile` (`rsi` is a deprecated alias)
- There is no `client_credentials` helper. Do not add one.
- Do not paste tokens or client secrets into tickets or public copy.
