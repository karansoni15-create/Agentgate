"""Attacks on the credential boundary (B1): threats S1-S7, T5, R1, I7, D2.

Each test tries to get a decision out of the gateway for a principal the
caller is not. Tests reach into TokenService's private key and signer on
purpose: the attacker modelled here is one who has everything except a
legitimately issued token for the identity they want, and in several cases
one who has the signing key itself.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets

import pytest

from agentgate import AuditLog, AuthError, Gateway, Policy, TokenService, ToolCallBlocked
from agentgate.identity import MAX_TOKEN_CHARS, VERSION

GOOD_PATH = {"path": "tenants/acme/docs/faq.md"}


def _parts(token: str) -> list[str]:
    return token.split(".")


def _decode_body(body: str) -> dict:
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def _encode_body(payload: dict) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _sign_with(key: bytes, kid: str, body: str) -> str:
    sig = hmac.new(key, f"{VERSION}.{kid}.{body}".encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(sig).decode().rstrip("=")


def _mint(service: TokenService, payload: dict, kid: str = "k1") -> str:
    """Craft a token with an arbitrary payload, signed with the real key."""
    body = _encode_body(payload)
    return f"{VERSION}.{kid}.{body}.{_sign_with(service._keys[kid], kid, body)}"


def _claims(service: TokenService, **overrides) -> dict:
    base = _decode_body(_parts(service.issue(sub="a1", tenant="acme", role="support_agent"))[2])
    base.update(overrides)
    return base


# --- S1: a role the caller merely claims is not a credential ----------------

@pytest.mark.parametrize("credential", [
    None, "", "   ", "support_agent", "analyst",
    "v1.k1.body", "v1.k1.body.sig.extra", "....", "v2.k1.body.sig",
])
def test_non_credentials_are_refused(gw, credential):
    with pytest.raises(ToolCallBlocked, match="authentication failed"):
        gw.call(credential, "read_file", GOOD_PATH)


def test_role_string_from_the_old_api_is_rejected_not_trusted(gw, reads):
    """The pre-0.3 call signature took a role. It must now authenticate nothing."""
    with pytest.raises(ToolCallBlocked, match="authentication failed"):
        gw.call("analyst", "read_file", {"path": "tenants/acme/reports/q3.md"})
    assert reads == []


# --- S2, S5, S6: forged, re-signed and mis-keyed credentials ----------------

def test_payload_edited_after_signing_is_refused(gw, tokens):
    token = tokens.issue(sub="a1", tenant="acme", role="support_agent")
    version, kid, body, sig = _parts(token)
    claims = _decode_body(body)
    claims["role"] = "analyst"          # escalate
    claims["tenant"] = "globex"         # and switch tenant
    forged = f"{version}.{kid}.{_encode_body(claims)}.{sig}"
    with pytest.raises(ToolCallBlocked, match="authentication failed"):
        gw.call(forged, "read_file", {"path": "tenants/globex/docs/faq.md"})


def test_credential_signed_with_another_key_is_refused(gw, tokens):
    attacker = TokenService.with_generated_key()
    token = attacker.issue(sub="a1", tenant="acme", role="support_agent")
    with pytest.raises(ToolCallBlocked, match="authentication failed"):
        gw.call(token, "read_file", GOOD_PATH)


def test_unknown_key_id_is_refused(gw, tokens):
    version, kid, body, sig = _parts(tokens.issue(sub="a1", tenant="acme", role="support_agent"))
    with pytest.raises(ToolCallBlocked, match="authentication failed"):
        gw.call(f"{version}.k99.{body}.{sig}", "read_file", GOOD_PATH)


@pytest.mark.parametrize("replacement", ["", "x", "AAAA"])
def test_signature_cannot_be_removed_or_guessed(gw, tokens, replacement):
    version, kid, body, _ = _parts(tokens.issue(sub="a1", tenant="acme", role="support_agent"))
    with pytest.raises(ToolCallBlocked, match="authentication failed"):
        gw.call(f"{version}.{kid}.{body}.{replacement}", "read_file", GOOD_PATH)


def test_algorithm_is_not_chosen_by_the_credential(tokens):
    """No 'alg' claim exists to confuse: an unknown claim is refused outright."""
    token = _mint(tokens, _claims(tokens, alg="none"))
    with pytest.raises(AuthError, match="unknown claim"):
        tokens.verify(token)


def test_signature_of_a_different_credential_does_not_transfer(gw, tokens):
    _, kid, body_a, _ = _parts(tokens.issue(sub="a1", tenant="acme", role="support_agent"))
    _, _, _, sig_b = _parts(tokens.issue(sub="a2", tenant="globex", role="analyst"))
    with pytest.raises(ToolCallBlocked, match="authentication failed"):
        gw.call(f"{VERSION}.{kid}.{body_a}.{sig_b}", "read_file", GOOD_PATH)


# --- S3: lifetime -----------------------------------------------------------

def test_expired_credential_is_refused(policy, tools, audit, owner):
    now = [1_000_000.0]
    service = TokenService({"k1": secrets.token_bytes(32)}, "k1", ttl_seconds=60,
                           clock=lambda: now[0])
    gateway = Gateway(policy, tools, audit, service, resource_owner=owner)
    token = service.issue(sub="a1", tenant="acme", role="support_agent")
    assert gateway.call(token, "read_file", GOOD_PATH)   # valid now
    now[0] += 61
    with pytest.raises(ToolCallBlocked, match="expired"):
        gateway.call(token, "read_file", GOOD_PATH)


def test_credential_from_the_future_is_refused(tokens):
    far = int(__import__("time").time()) + 86_400
    token = _mint(tokens, _claims(tokens, iat=far, exp=far + 60))
    with pytest.raises(AuthError, match="not yet valid"):
        tokens.verify(token)


def test_credential_expiring_before_issuance_is_refused(tokens):
    claims = _claims(tokens)
    token = _mint(tokens, {**claims, "exp": claims["iat"] - 1})
    with pytest.raises(AuthError, match="expires before"):
        tokens.verify(token)


@pytest.mark.parametrize("claims_patch", [
    {"exp": True}, {"iat": True}, {"exp": "9999999999"}, {"jti": ""},
])
def test_claim_types_are_enforced(tokens, claims_patch):
    token = _mint(tokens, _claims(tokens, **claims_patch))
    with pytest.raises(AuthError):
        tokens.verify(token)


def test_missing_claim_is_refused(tokens):
    claims = _claims(tokens)
    del claims["tenant"]
    with pytest.raises(AuthError, match="missing claim"):
        tokens.verify(_mint(tokens, claims))


# --- T5: identifiers cannot carry glob metacharacters -----------------------

@pytest.mark.parametrize("tenant", ["*", "acme/*", "../globex", "ACME", "a" * 100, ""])
def test_malformed_tenant_cannot_be_issued(tokens, tenant):
    with pytest.raises(AuthError, match="not a well-formed identifier"):
        tokens.issue(sub="a1", tenant=tenant, role="support_agent")


def test_glob_metacharacter_in_tenant_is_refused_even_when_properly_signed(gw, tokens, reads):
    """An issuer bug must not hand out a wildcard tenant that widens every rule."""
    token = _mint(tokens, _claims(tokens, tenant="*"))
    with pytest.raises(ToolCallBlocked, match="authentication failed"):
        gw.call(token, "read_file", {"path": "tenants/globex/docs/faq.md"})
    assert reads == []


# --- D2: oversized credential ----------------------------------------------

def test_oversized_credential_is_refused_before_hashing(gw, tokens):
    token = tokens.issue(sub="a1", tenant="acme", role="support_agent")
    with pytest.raises(ToolCallBlocked, match="implausibly long"):
        gw.call(token + "A" * MAX_TOKEN_CHARS, "read_file", GOOD_PATH)


# --- R1, I7: what the refusal records and what it reveals -------------------

def test_authentication_failure_is_audited_and_the_credential_is_not_logged(gw, audit, tokens):
    token = _mint(tokens, _claims(tokens, role="analyst"))  # valid signature, so use a real one
    bad = token[:-4] + "ZZZZ"
    with pytest.raises(ToolCallBlocked):
        gw.call(bad, "read_file", GOOD_PATH)
    log = audit.path.read_text(encoding="utf-8")
    entry = json.loads(log.splitlines()[-1])
    assert entry["outcome"] == "deny"
    assert "authentication failed" in entry["reason"]
    assert entry["sub"] is None and entry["tenant"] is None and entry["role"] is None
    assert bad not in log and bad[:40] not in log


@pytest.mark.parametrize("builder", [
    lambda s: _parts(s.issue(sub="a1", tenant="acme", role="support_agent"))[0:2] + ["x", "y"],
])
def test_failure_message_does_not_name_the_key(tokens, builder):
    version, kid, body, sig = builder(tokens)
    with pytest.raises(AuthError) as exc:
        tokens.verify(f"{version}.{kid}.{body}.{sig}")
    message = str(exc.value)
    assert kid not in message
    assert all(secret.hex() not in message for secret in tokens._keys.values())


# --- S4: replay. No control exists; this test documents the gap -------------

@pytest.mark.xfail(strict=True, reason=(
    "THREAT S4: no replay or revocation store. Accepted for 0.3.0; a deployment should verify an identity provider's token instead"))
def test_valid_credential_cannot_be_replayed(gw, tokens):
    """THREAT S4. Expected to fail: there is no replay or revocation store.

    A token captured from one call can be presented again by anyone who holds
    it, for the whole of its TTL.
    """
    token = tokens.issue(sub="a1", tenant="acme", role="support_agent")
    assert gw.call(token, "read_file", GOOD_PATH)
    with pytest.raises(ToolCallBlocked):
        gw.call(token, "read_file", GOOD_PATH)


# --- key hygiene ------------------------------------------------------------

@pytest.mark.parametrize("keys,active", [
    ({}, "k1"),
    ({"k1": b"short"}, "k1"),
    ({"k1": "not-bytes"}, "k1"),
    ({"k1": secrets.token_bytes(32)}, "k2"),
    ({"K 1": secrets.token_bytes(32)}, "K 1"),
])
def test_unusable_keyring_is_refused_at_construction(keys, active):
    with pytest.raises(ValueError):
        TokenService(keys, active)


def test_key_rotation_keeps_old_credentials_valid(policy, tools, audit, owner):
    old, new = secrets.token_bytes(32), secrets.token_bytes(32)
    issuer_old = TokenService({"k1": old}, "k1")
    verifier = TokenService({"k1": old, "k2": new}, "k2")
    gateway = Gateway(policy, tools, audit, verifier, resource_owner=owner)
    assert gateway.call(issuer_old.issue(sub="a1", tenant="acme", role="support_agent"),
                        "read_file", GOOD_PATH)
