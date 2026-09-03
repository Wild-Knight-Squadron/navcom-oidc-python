"""PKCE S256 helpers. NAVCOM-ID rejects `plain`."""

from __future__ import annotations

import base64
import hashlib
import secrets
from typing import Tuple


def s256_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def create_pkce_pair(nbytes: int = 32) -> Tuple[str, str]:
    verifier = secrets.token_urlsafe(nbytes)
    return verifier, s256_challenge(verifier)
