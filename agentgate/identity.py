"""Authenticated caller identity: who is calling, for which tenant, in which role.

Before this module the gateway trusted a role string handed to it by its
caller, so anything able to reach `Gateway.call` could claim any role. A
principal is now proved with a signed, expiring token, and the role and tenant
used for the authorisation decision are read *only* from that verified token,
never from the call arguments.

The token is deliberately small and self-contained: HMAC-SHA256 over a
canonical JSON payload, so the project keeps a stdlib-only runtime. It is not
a JWT and is not interoperable by design; a real deployment would verify an
OIDC token from the organisation's identity provider and map its claims onto
`Principal`. Two JWT failure modes are avoided structurally rather than by
checking for them: the algorithm is fixed by the token's version prefix and is
never read from the payload, and the signature is compared in constant time.

Known gap, recorded in docs/threat-model.md: there is no replay or revocation
store. A valid token that leaks can be reused by anyone holding it until it
expires. `jti` is carried so that a future deployment can add one.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from dataclasses import dataclass
from typing import Any, Callable, Mapping

VERSION = "v1"
MIN_KEY_BYTES = 32
MAX_TOKEN_CHARS = 4096
DEFAULT_TTL_SECONDS = 900
CLOCK_SKEW_SECONDS = 60

# Identifiers appear in policy glob patterns after substitution, so a value
# containing a glob metacharacter could widen the pattern it is spliced into.
# Restricting the character set at verification time removes that class of
# attack instead of relying on every call site to escape correctly.
_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_CLAIMS = {"sub", "tenant", "role", "iat", "exp", "jti"}


class AuthError(ValueError):
    """Raised when a credential is missing, malformed, unsigned or expired."""


@dataclass(frozen=True)
class Principal:
    """A verified caller. Never constructed from untrusted input directly."""

    sub: str
    tenant: str
    role: str
    jti: str = ""
    exp: int = 0


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _b64decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(text + pad)
    except (ValueError, TypeError) as exc:
        raise AuthError("token segment is not valid base64url") from exc


def _canonical(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def _require_id(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _ID_PATTERN.match(value):
        raise AuthError(f"claim '{field}' is not a well-formed identifier")
    return value


class TokenService:
    """Issues and verifies caller tokens.

    `keys` maps a key id to a secret of at least 32 bytes, so a key can be
    rotated by adding a new id and issuing under it while old tokens still
    verify. `clock` is injectable so expiry can be tested without sleeping.
    """

    def __init__(
        self,
        keys: Mapping[str, bytes],
        active_kid: str,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        clock: Callable[[], float] = time.time,
    ):
        if not keys:
            raise ValueError("at least one signing key is required")
        for kid, key in keys.items():
            if not _ID_PATTERN.match(str(kid)):
                raise ValueError(f"key id {kid!r} is not a well-formed identifier")
            if not isinstance(key, bytes) or len(key) < MIN_KEY_BYTES:
                raise ValueError(f"key {kid!r} must be at least {MIN_KEY_BYTES} bytes")
        if active_kid not in keys:
            raise ValueError(f"active key id {active_kid!r} is not in the keyring")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        self._keys = dict(keys)
        self._active_kid = active_kid
        self._ttl = ttl_seconds
        self._clock = clock

    @classmethod
    def with_generated_key(cls, **kwargs: Any) -> "TokenService":
        """Convenience for tests and demos: one random key, id 'k1'."""
        return cls({"k1": secrets.token_bytes(MIN_KEY_BYTES)}, "k1", **kwargs)

    def _sign(self, kid: str, signing_input: bytes) -> str:
        return _b64encode(hmac.new(self._keys[kid], signing_input, hashlib.sha256).digest())

    def issue(self, sub: str, tenant: str, role: str, ttl_seconds: int | None = None) -> str:
        now = int(self._clock())
        payload = {
            "sub": _require_id(sub, "sub"),
            "tenant": _require_id(tenant, "tenant"),
            "role": _require_id(role, "role"),
            "iat": now,
            "exp": now + (ttl_seconds if ttl_seconds is not None else self._ttl),
            "jti": secrets.token_hex(8),
        }
        body = _b64encode(_canonical(payload))
        signing_input = f"{VERSION}.{self._active_kid}.{body}".encode()
        return f"{VERSION}.{self._active_kid}.{body}.{self._sign(self._active_kid, signing_input)}"

    def verify(self, token: Any) -> Principal:
        """Return the verified `Principal`, or raise `AuthError`.

        Every failure raises the same exception type: a caller cannot tell a
        wrong signature from an unknown key id by the control flow it sees.
        """
        if not isinstance(token, str) or not token:
            raise AuthError("no credential supplied")
        if len(token) > MAX_TOKEN_CHARS:
            raise AuthError("credential is implausibly long")

        parts = token.split(".")
        if len(parts) != 4:
            raise AuthError("credential is malformed")
        version, kid, body, signature = parts

        # The algorithm comes from the version prefix we accept, not from the
        # token's own contents, so there is no algorithm to confuse.
        if version != VERSION:
            raise AuthError("unsupported credential version")
        if kid not in self._keys or not signature:
            raise AuthError("credential signature is not valid")

        expected = self._sign(kid, f"{version}.{kid}.{body}".encode())
        if not hmac.compare_digest(expected, signature):
            raise AuthError("credential signature is not valid")

        try:
            payload = json.loads(_b64decode(body))
        except json.JSONDecodeError as exc:
            raise AuthError("credential payload is not valid JSON") from exc
        if not isinstance(payload, dict):
            raise AuthError("credential payload is not an object")

        unknown = set(payload) - _CLAIMS
        if unknown:
            # Matches the policy loader's stance: an unrecognised claim is a
            # mistake worth surfacing, not something to ignore silently.
            raise AuthError(f"unknown claim(s) {sorted(unknown)}")
        missing = _CLAIMS - set(payload)
        if missing:
            raise AuthError(f"missing claim(s) {sorted(missing)}")

        sub = _require_id(payload["sub"], "sub")
        tenant = _require_id(payload["tenant"], "tenant")
        role = _require_id(payload["role"], "role")
        iat, exp = payload["iat"], payload["exp"]
        # bool is an int subclass; reject it so `"exp": true` cannot pass.
        for name, value in (("iat", iat), ("exp", exp)):
            if not isinstance(value, int) or isinstance(value, bool):
                raise AuthError(f"claim '{name}' must be an integer timestamp")
        if not isinstance(payload["jti"], str) or not payload["jti"]:
            raise AuthError("claim 'jti' must be a non-empty string")
        if exp <= iat:
            raise AuthError("credential expires before it was issued")

        now = self._clock()
        if now >= exp:
            raise AuthError("credential has expired")
        if iat > now + CLOCK_SKEW_SECONDS:
            raise AuthError("credential is not yet valid")

        return Principal(sub=sub, tenant=tenant, role=role, jti=payload["jti"], exp=exp)
