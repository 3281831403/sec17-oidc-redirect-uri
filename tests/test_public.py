"""Public acceptance tests for authorization request validation."""

from __future__ import annotations

from oidcguard import (
    STAGES,
    compile_policy,
    decide,
    match_redirect,
    profile,
    read_request,
    resolve_client,
    run_authorize,
    verify_binding,
)

NOW = 1700000000
STATE = "state-12345678"
NONCE = "nonce-12345678"
CHALLENGE = "A" * 43


def policy(**over):
    raw = {
        "issuer": "https://op.example",
        "clients": [
            {"client_id": "web-app", "type": "web", "redirect_uris": ["https://app.example/callback"]},
            {"client_id": "cli", "type": "native", "redirect_uris": ["http://127.0.0.1:8080/cb"]},
            {"client_id": "cli-two", "type": "native", "redirect_uris": ["http://127.0.0.1:0/cb"]},
            {"client_id": "tenant-app", "type": "web", "redirect_uris": ["https://app.example/cb?tenant=a"]},
        ],
        "max_age": 3600,
        "clock": NOW,
    }
    raw.update(over)
    return {"relying_party": raw}


def request(**over):
    raw = {
        "client_id": "web-app",
        "redirect_uri": "https://app.example/callback",
        "response_type": "code",
        "response_mode": "query",
        "state": STATE,
        "nonce": NONCE,
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
        "max_age": None,
        "now": NOW,
    }
    raw.update(over)
    return raw


def test_registered_target_is_not_a_prefix():
    state = run_authorize(policy(), request(redirect_uri="https://app.example/callbackXYZ"))
    assert state["state"] == "skipped"
    assert state["reason"] == "redirect_mismatch"


def test_registered_path_is_case_sensitive():
    state = run_authorize(policy(), request(redirect_uri="https://app.example/Callback"))
    assert state["state"] == "skipped"
    assert state["reason"] == "redirect_mismatch"


def test_registered_target_never_carries_a_fragment():
    state = run_authorize(policy(), request(redirect_uri="https://app.example/callback#token=1"))
    assert state["state"] == "rejected"
    assert state["stages"] == list(STAGES[:4])


def test_fixed_loopback_port_must_match():
    state = run_authorize(
        policy(), request(client_id="cli", redirect_uri="http://127.0.0.1:9090/cb")
    )
    assert state["state"] == "skipped"
    assert state["reason"] == "redirect_mismatch"


def test_hybrid_response_type_is_refused():
    state = run_authorize(policy(), request(response_type="code token"))
    assert state["state"] == "skipped"
    assert state["reason"] == "unsupported_response_type"