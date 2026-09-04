from __future__ import annotations

import json
from urllib.request import Request

from navcom_oidc import DEFAULT_SCOPE, PRODUCTION_ISSUER, SANDBOX_ISSUER, NavcomOIDC, create_pkce_pair, s256_challenge


class FakeResp:
    def __init__(self, payload, status=200):
        self._raw = json.dumps(payload).encode("utf-8")
        self.status = status

    def read(self):
        return self._raw


class FakeOpener:
    def __init__(self, handler):
        self.handler = handler
        self.requests = []

    def open(self, req: Request):
        self.requests.append(req)
        return self.handler(req)


def test_default_scope_and_issuers():
    assert DEFAULT_SCOPE == ("openid", "profile", "rsi.profile")
    assert PRODUCTION_ISSUER == "https://navcom.ai"
    assert SANDBOX_ISSUER == "https://id-dev.navcom.ai"


def test_pkce_s256():
    verifier, challenge = create_pkce_pair()
    assert challenge == s256_challenge(verifier)
    assert "plain" not in challenge


def test_authorization_url_is_s256():
    client = NavcomOIDC("navcom-demo", redirect_uri="http://localhost:8000/cb")
    url, verifier = client.authorization_url(state="abc")
    assert url.startswith("https://navcom.ai/oauth/authorize?")
    assert "code_challenge_method=S256" in url
    assert "response_type=code" in url
    assert "openid" in url and "profile" in url and "rsi.profile" in url
    assert "code_challenge_method=S256" in url
    assert verifier


def test_sandbox_issuer():
    client = NavcomOIDC("navcom-demo", redirect_uri="http://localhost/cb", sandbox=True)
    url, _ = client.authorization_url(state="x")
    assert url.startswith("https://id-dev.navcom.ai/oauth/authorize")


def test_exchange_userinfo_me_refresh():
    calls = []

    def handler(req: Request):
        calls.append((req.full_url, req.get_method(), req.data, req.headers))
        if req.full_url.endswith("/oauth/token"):
            body = req.data.decode() if req.data else ""
            if "grant_type=refresh_token" in body:
                return FakeResp(
                    {
                        "access_token": "new-access",
                        "refresh_token": "rotated",
                        "token_type": "Bearer",
                    }
                )
            return FakeResp(
                {
                    "access_token": "access-1",
                    "refresh_token": "refresh-1",
                    "id_token": "id.jwt",
                    "token_type": "Bearer",
                }
            )
        if req.full_url.endswith("/oauth/userinfo"):
            return FakeResp({"sub": "14", "rsi_handle": "Yuka"})
        if req.full_url.endswith("/oauth/v1/me"):
            return FakeResp({"sub": "14", "rsi_handle": "Yuka", "discover_by_identity": False})
        raise AssertionError(req.full_url)

    opener = FakeOpener(handler)
    client = NavcomOIDC("navcom-demo", redirect_uri="http://localhost/cb", opener=opener)
    tokens = client.exchange_code("the-code", "the-verifier")
    assert tokens["access_token"] == "access-1"
    info = client.userinfo(tokens["access_token"])
    assert info["sub"] == "14"
    assert info["rsi_handle"] == "Yuka"
    me = client.me(tokens["access_token"])
    assert me["sub"] == "14"
    rotated = client.refresh(tokens["refresh_token"])
    assert rotated["refresh_token"] == "rotated"
    assert rotated["refresh_token"] != tokens["refresh_token"]
    assert any("grant_type=authorization_code" in ((c[2] or b"").decode()) for c in calls if c[2])
    assert any("code_verifier=the-verifier" in ((c[2] or b"").decode()) for c in calls if c[2])
    assert any("grant_type=refresh_token" in ((c[2] or b"").decode()) for c in calls if c[2])
    assert "client_credentials" not in json.dumps([c[0] for c in calls])


def test_source_has_no_client_credentials_helper():
    from pathlib import Path

    src = Path(__file__).resolve().parents[1] / "src" / "navcom_oidc" / "client.py"
    text = src.read_text()
    assert "client_credentials" not in text
