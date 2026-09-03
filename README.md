# Sign in with NAVCOM — Python

Let a player sign into your app with their NAVCOM account. You get a stable `sub` and, if they share it, their verified RSI handle.

This client talks to **Authorization Code + PKCE S256** only. It will not request a client-credentials token.

## 5-minute path

1. Register an app at [navcom.ai/developers](https://navcom.ai/developers). Add your redirect URL. Copy `client_id` (and the secret once, if the app is confidential).
2. Clone [github.com/Wild-Knight-Squadron/navcom-oidc-python](https://github.com/Wild-Knight-Squadron/navcom-oidc-python) (or use `clients/python` in NAVCOM-API):

   ```bash
   pip install .
   ```

3. Build the authorize URL (PKCE S256 is automatic). Default scopes: `openid profile rsi`.
4. After the redirect, exchange the `code` with the verifier you stored.
5. Call userinfo or `/oauth/v1/me` and print `sub` + `rsi_handle`.

```python
from navcom_oidc import NavcomOIDC

client = NavcomOIDC(
    "navcom-your-client-id",
    redirect_uri="http://localhost:8000/callback",
    # issuer="https://id-dev.navcom.ai",  # when the sandbox exists
)
url, verifier = client.authorization_url(state="unguessable")
# send the browser to url; keep verifier in the session

tokens = client.exchange_code(code, verifier)
me = client.userinfo(tokens["access_token"])
# or: me = client.me(tokens["access_token"])
print(me["sub"], me.get("rsi_handle"))

# Refresh rotates: save tokens["refresh_token"] from this response.
tokens = client.refresh(tokens["refresh_token"])
```

Production: `https://navcom.ai`  
Sandbox (when live): `https://id-dev.navcom.ai`  
Guide: [navcom.ai/developers](https://navcom.ai/developers) · [docs](https://navcom.ai/docs#navcom-id)

## For implementers

- Discovery: `GET {issuer}/.well-known/openid-configuration`
- Authorize always includes `code_challenge_method=S256`
- Token grants: `authorization_code`, `refresh_token` (rotation — the previous refresh is revoked)
- `userinfo()` → `GET /oauth/userinfo`
- `me()` → `GET /oauth/v1/me`
- The verified-handle scope is `rsi`. There is no `client_credentials` grant in this package.
