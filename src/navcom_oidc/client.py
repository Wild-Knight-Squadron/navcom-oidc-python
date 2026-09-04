"""Minimal NAVCOM-ID client: authorize URL, code exchange, userinfo/me, refresh."""

from __future__ import annotations

import json
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from .pkce import create_pkce_pair

PRODUCTION_ISSUER = "https://navcom.ai"
SANDBOX_ISSUER = "https://id-dev.navcom.ai"
DEFAULT_SCOPE = ("openid", "profile", "rsi.profile")


class NavcomOIDCError(Exception):
    def __init__(self, message: str, *, status: Optional[int] = None, body: Any = None):
        super().__init__(message)
        self.status = status
        self.body = body


class NavcomOIDC:
    def __init__(
        self,
        client_id: str,
        *,
        redirect_uri: str,
        client_secret: Optional[str] = None,
        issuer: str = PRODUCTION_ISSUER,
        sandbox: bool = False,
        scope: Sequence[str] = DEFAULT_SCOPE,
        opener=None,
    ):
        if sandbox:
            issuer = SANDBOX_ISSUER
        self.client_id = client_id
        self.client_secret = client_secret
        self.redirect_uri = redirect_uri
        self.issuer = issuer.rstrip("/")
        self.scope = tuple(scope)
        self._opener = opener

    def authorization_url(
        self,
        *,
        state: str,
        scope: Optional[Sequence[str]] = None,
        verifier: Optional[str] = None,
    ) -> Tuple[str, str]:
        """Return (authorize_url, code_verifier). Always S256."""
        if verifier is None:
            verifier, challenge = create_pkce_pair()
        else:
            from .pkce import s256_challenge

            challenge = s256_challenge(verifier)
        params = {
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "scope": " ".join(scope or self.scope),
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        return f"{self.issuer}/oauth/authorize?{urlencode(params)}", verifier

    def exchange_code(self, code: str, verifier: str) -> Dict[str, Any]:
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.redirect_uri,
            "client_id": self.client_id,
            "code_verifier": verifier,
        }
        if self.client_secret:
            data["client_secret"] = self.client_secret
        return self._form(f"{self.issuer}/oauth/token", data)

    def refresh(self, refresh_token: str) -> Dict[str, Any]:
        """Rotate the refresh token. Store the new refresh_token; the old one is dead."""
        data = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": self.client_id,
        }
        if self.client_secret:
            data["client_secret"] = self.client_secret
        return self._form(f"{self.issuer}/oauth/token", data)

    def userinfo(self, access_token: str) -> Dict[str, Any]:
        return self._get(f"{self.issuer}/oauth/userinfo", access_token)

    def me(self, access_token: str) -> Dict[str, Any]:
        return self._get(f"{self.issuer}/oauth/v1/me", access_token)

    def _form(self, url: str, fields: Mapping[str, str]) -> Dict[str, Any]:
        body = urlencode(fields).encode("utf-8")
        req = Request(url, data=body, method="POST")
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        req.add_header("Accept", "application/json")
        return self._read(req)

    def _get(self, url: str, access_token: str) -> Dict[str, Any]:
        req = Request(url, method="GET")
        req.add_header("Authorization", f"Bearer {access_token}")
        req.add_header("Accept", "application/json")
        return self._read(req)

    def _read(self, req: Request) -> Dict[str, Any]:
        opener = self._opener
        try:
            if opener is not None:
                resp = opener.open(req)
            else:
                resp = urlopen(req, timeout=30)
            raw = resp.read().decode("utf-8")
        except HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            raise NavcomOIDCError(f"HTTP {exc.code}", status=exc.code, body=raw) from exc
        except URLError as exc:
            raise NavcomOIDCError(str(exc.reason)) from exc
        if not raw:
            return {}
        try:
            return json.loads(raw)
        except json.JSONDecodeError as exc:
            raise NavcomOIDCError("Response was not JSON", body=raw) from exc
