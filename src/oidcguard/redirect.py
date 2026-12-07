"""Authorization request validation for an OpenID provider.

Six ordered stages: policy, request, client, redirect, pkce, decision.
A redirect target is either registered verbatim or it is an open redirect;
there is no helpful middle ground.
"""

from __future__ import annotations

import hashlib
import re

__all__ = (
    "ERROR",
    "STAGES",
    "profile",
    "compile_policy",
    "read_request",
    "resolve_client",
    "match_redirect",
    "verify_binding",
    "decide",
    "run_authorize",
)

ERROR = "invalid authorization request"
STAGES = ("policy", "request", "client", "redirect", "pkce", "decision")
TYPES = ("web", "native")
MODES = ("query", "form_post")
LOOPBACK = ("127.0.0.1", "localhost")
URI = re.compile(r"^(https?)://([A-Za-z0-9.-]+)(?::(\d{1,5}))?([^?#]*)(\?[^#]*)?(#.*)?$")
CLIENT = re.compile(r"^[a-z][a-z0-9-]{2,31}$")
STATE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
NONCE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
VERIFIER = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason, **extra):
    body = {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }
    body.update(extra)
    return body


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _normalize(uri, native):
    match = URI.match(uri)
    if match is None:
        _fail()
    scheme = match.group(1)
    host = match.group(2).lower()
    port = match.group(3)
    if match.group(6) is not None:
        # A fragment can never name a registered target; its presence
        # makes the whole URI malformed.
        _fail()
    if scheme == "http":
        if not native or host not in LOOPBACK:
            _fail()
        number = 80 if port is None else int(port)
    else:
        number = 443 if port is None else int(port)
    if not 0 <= number <= 65535:
        _fail()
    return {
        "scheme": scheme,
        "host": host,
        "port": number,
        "path": match.group(4) or "/",
        "query": match.group(5) or "",
    }


def _match_entry(entry, target, native):
    """Exact five-tuple match; no prefix or substring matching.

    The only divergence from strict equality is the native loopback
    exemption, and it applies solely when the *registered* port is
    literally zero, letting the OS-assigned ephemeral port differ.
    """
    if entry["scheme"] != target["scheme"] or entry["host"] != target["host"]:
        return False
    if entry["path"] != target["path"] or entry["query"] != target["query"]:
        return False
    if entry["port"] == target["port"]:
        return True
    if (
        native
        and entry["port"] == 0
        and target["host"] in LOOPBACK
    ):
        return True
    return False


def profile():
    """Report the stage order, the client types and the binding budgets."""
    return {
        "stages": list(STAGES),
        "types": list(TYPES),
        "modes": list(MODES),
        "loopback": list(LOOPBACK),
    }


def compile_policy(document):
    """Validate the provider policy, its clients and their registered targets."""
    if not isinstance(document, dict) or set(document) != {"relying_party"}:
        _fail()
    raw = _exact(document["relying_party"], ("issuer", "clients", "max_age", "clock"))
    issuer = _text(raw["issuer"], 96)
    if not issuer.startswith("https://"):
        _fail()
    clients = []
    for item in _items(raw["clients"], 1, 4):
        entry = _exact(item, ("client_id", "type", "redirect_uris"))
        ident = _text(entry["client_id"], 32)
        if CLIENT.match(ident) is None:
            _fail()
        if any(ident == seen["client_id"] for seen in clients):
            _fail()
        kind = _text(entry["type"], 8)
        if kind not in TYPES:
            _fail()
        registered = []
        for uri in _items(entry["redirect_uris"], 1, 4):
            text = _text(uri, 256)
            target = _normalize(text, kind == "native")
            if any(_match_entry(seen, target, False) for seen in registered):
                _fail()
            registered.append(target)
        clients.append({"client_id": ident, "type": kind, "registered": registered})
    max_age = _int(raw["max_age"], 60, 86400)
    clock = _int(raw["clock"], 0, 4102444800)
    return {
        "state": "ready",
        "stage": "policy",
        "stages": list(STAGES[:1]),
        "issuer": issuer,
        "clients": clients,
        "max_age": max_age,
        "clock": clock,
    }


def read_request(policy, request):
    """Validate the authorization request envelope."""
    if policy.get("state") != "ready":
        return policy
    raw = _exact(
        request,
        (
            "client_id",
            "redirect_uri",
            "response_type",
            "response_mode",
            "state",
            "nonce",
            "code_challenge",
            "code_challenge_method",
            "max_age",
            "now",
        ),
    )
    ident = _text(raw["client_id"], 32)
    redirect_uri = _text(raw["redirect_uri"], 256)
    response_type = _text(raw["response_type"], 32)
    mode = _text(raw["response_mode"], 16)
    state = _text(raw["state"], 64)
    nonce = raw["nonce"]
    if nonce is not None:
        nonce = _text(nonce, 64)
    challenge = raw["code_challenge"]
    if challenge is not None:
        challenge = _text(challenge, 128)
    method = raw["code_challenge_method"]
    if method is not None:
        method = _text(method, 8)
    max_age = raw["max_age"]
    if max_age is not None:
        max_age = _int(max_age, 1, 86400)
    now = _int(raw["now"], 0, 4102444800)
    return {
        "state": "read",
        "stage": "request",
        "stages": list(STAGES[:2]),
        "issuer": policy["issuer"],
        "clients": policy["clients"],
        "policy_max_age": policy["max_age"],
        "clock": policy["clock"],
        "client_id": ident,
        "redirect_uri": redirect_uri,
        "response_type": response_type,
        "response_mode": mode,
        "state_param": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": method,
        "max_age": max_age,
        "now": now,
    }


def resolve_client(read):
    """Find the client and pin the response type and mode combination."""
    if read.get("state") != "read":
        return read
    client = None
    for entry in read["clients"]:
        if entry["client_id"] == read["client_id"]:
            client = entry
            break
    if client is None:
        return _skip("client", "unknown_client")
    if read["response_type"] != "code":
        # "code token", "token code" and any other combination are
        # hybrid/implicit flows and are refused outright.
        return _skip("client", "unsupported_response_type")
    if read["response_mode"] not in MODES:
        # The code flow may only return via query or form_post;
        # a fragment would leak the code into the user agent.
        return _skip("client", "bad_response_mode")
    state = dict(read)
    state.update(
        {
            "state": "cliented",
            "stage": "client",
            "stages": list(STAGES[:3]),
            "client": client,
        }
    )
    return state


def match_redirect(cliented):
    """Match the request target against the registered targets, verbatim."""
    if cliented.get("state") != "cliented":
        return cliented
    native = cliented["client"]["type"] == "native"
    target = _normalize(cliented["redirect_uri"], native)
    chosen = None
    for entry in cliented["client"]["registered"]:
        if _match_entry(entry, target, native):
            chosen = entry
            break
    if chosen is None:
        return _skip("redirect", "redirect_mismatch")
    state = dict(cliented)
    state.update(
        {
            "state": "redirected",
            "stage": "redirect",
            "stages": list(STAGES[:4]),
            "target": chosen,
        }
    )
    return state


def verify_binding(redirected):
    """Check state, nonce, PKCE and the requested authentication age."""
    if redirected.get("state") != "redirected":
        return redirected
    if STATE.match(redirected["state_param"]) is None:
        return _skip("pkce", "bad_state")
    nonce = redirected["nonce"]
    if nonce is None or NONCE.match(nonce) is None:
        return _skip("pkce", "bad_nonce")
    challenge = redirected["code_challenge"]
    if challenge is None or VERIFIER.match(challenge) is None:
        return _skip("pkce", "pkce_required")
    if redirected["code_challenge_method"] != "S256":
        # "plain" stores the verifier in the clear and is refused.
        return _skip("pkce", "bad_pkce_method")
    if redirected["max_age"] is not None and redirected["max_age"] > redirected["policy_max_age"]:
        return _skip("pkce", "max_age_exceeded")
    state = dict(redirected)
    state.update({"state": "bound", "stage": "pkce", "stages": list(STAGES[:5])})
    return state


def decide(bound):
    """Return the normalized authorization decision."""
    if bound.get("state") != "bound":
        return bound
    target = bound["target"]
    material = "|".join(
        [
            bound["issuer"],
            bound["client_id"],
            target["scheme"],
            target["host"],
            str(target["port"]),
            target["path"],
            bound["response_mode"],
            bound["state_param"],
        ]
    )
    return {
        "state": "authorized",
        "stage": "decision",
        "stages": list(STAGES),
        "allowed": True,
        "client_id": bound["client_id"],
        "client_type": bound["client"]["type"],
        "redirect_uri": "{scheme}://{host}:{port}{path}{query}".format(**target),
        "response_mode": bound["response_mode"],
        "max_age": bound["max_age"],
        "request_id": hashlib.sha256(material.encode("utf-8")).hexdigest()[:16],
    }


def run_authorize(document, request):
    """Drive policy, request, client, redirect, pkce and decision."""
    try:
        policy = compile_policy(document)
    except (ValueError, TypeError):
        return _reject("policy", "malformed_policy")
    try:
        read = read_request(policy, request)
    except (ValueError, TypeError, AttributeError):
        return _reject("request", "malformed_request")
    if read.get("state") != "read":
        return read
    try:
        cliented = resolve_client(read)
    except (ValueError, TypeError, KeyError):
        return _reject("client", "malformed_client")
    if cliented.get("state") != "cliented":
        return cliented
    try:
        redirected = match_redirect(cliented)
    except (ValueError, TypeError, KeyError):
        return _reject("redirect", "malformed_redirect")
    if redirected.get("state") != "redirected":
        return redirected
    try:
        bound = verify_binding(redirected)
    except (ValueError, TypeError, KeyError):
        return _reject("pkce", "malformed_binding")
    if bound.get("state") != "bound":
        return bound
    try:
        return decide(bound)
    except (ValueError, TypeError, KeyError):
        return _reject("decision", "malformed_decision")