"""Claude Pro/Max subscription sign-in (Anthropic OAuth): the PKCE flow, token refresh, and that a signed-in
request carries a Bearer token and the Claude Code identity. The token endpoints are faked; no network is used."""
from __future__ import annotations

import base64
import hashlib
import json
import stat
import time
import urllib.parse

import pytest

from fake_providers import FakeAnthropic, text
from fakes import load_runtime, make_session
from freehand.runtime import auth, providers
from freehand.runtime.agent import claude_plan_signs


def _challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def test_claude_login_stores_the_subscription_tokens_privately(isolated_home, monkeypatch):
    seen: dict = {}

    def fake_post(payload, what, timeout=60):
        seen["payload"], seen["what"] = payload, what
        return {"access_token": "oat-new", "refresh_token": "rt-new", "expires_in": 3600, "scope": "user:inference"}

    monkeypatch.setattr(auth, "post_anthropic_token", fake_post)
    urls: list[str] = []
    store = auth.Store()
    record = auth.anthropic_login(store, open_browser=urls.append, notify=lambda s: None,
                                  read_code=lambda: "auth-code-1#" + urllib.parse.parse_qs(
                                      urllib.parse.urlsplit(urls[0]).query)["state"][0])

    assert record["access_token"] == "oat-new" and store.has_anthropic_login()
    q = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(urls[0]).query).items()}
    assert urls[0].startswith(auth.ANTHROPIC_AUTHORIZE_URL)
    assert q["client_id"] == auth.ANTHROPIC_OAUTH_CLIENT_ID and q["response_type"] == "code"
    assert q["code_challenge_method"] == "S256" and q["redirect_uri"] == auth.ANTHROPIC_REDIRECT_URI
    assert q["scope"] == auth.ANTHROPIC_SCOPES
    assert seen["what"] == "exchange" and seen["payload"]["grant_type"] == "authorization_code"
    assert seen["payload"]["code"] == "auth-code-1"
    assert _challenge(seen["payload"]["code_verifier"]) == q["code_challenge"]   # PKCE binds the exchange

    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600
    assert json.loads(store.path.read_text())["anthropic"]["refresh_token"] == "rt-new"


def test_claude_login_rejects_a_mismatched_state(isolated_home, monkeypatch):
    monkeypatch.setattr(auth, "post_anthropic_token",
                        lambda *a, **k: pytest.fail("the code must not be exchanged when the state does not match"))
    store = auth.Store()
    with pytest.raises(auth.AuthError):
        auth.anthropic_login(store, open_browser=lambda u: None, notify=lambda s: None,
                             read_code=lambda: "code#not-the-state")
    assert not store.has_anthropic_login()


def test_claude_token_refreshes_near_expiry_and_a_dead_grant_clears_the_sign_in(isolated_home, monkeypatch):
    store = auth.Store()
    store.set_anthropic_plan({"access_token": "old", "refresh_token": "rt-1", "expires_at": time.time() - 1})
    calls: list = []

    def fake_post(payload, what, timeout=60):
        calls.append((payload["grant_type"], what))
        return {"access_token": "fresh", "refresh_token": "rt-2", "expires_in": 3600}

    monkeypatch.setattr(auth, "post_anthropic_token", fake_post)
    assert store.anthropic_access_token() == "fresh"
    assert calls == [("refresh_token", "refresh")]
    assert store.anthropic_plan()["refresh_token"] == "rt-2"           # the rotated token is persisted

    def dead(payload, what, timeout=60):
        raise auth.AnthropicTokenError(400, "invalid_grant")

    monkeypatch.setattr(auth, "post_anthropic_token", dead)
    store.set_anthropic_plan({"access_token": "old", "refresh_token": "rt-2", "expires_at": time.time() - 1})
    with pytest.raises(auth.NeedLogin):
        store.anthropic_access_token()
    assert not store.has_anthropic_login()                            # a dead grant forgets the sign-in


def test_claude_plan_signs_only_on_the_native_anthropic_address():
    base = providers.Anthropic.api_base
    assert claude_plan_signs({"provider": "anthropic", "auth": "claude"})
    assert claude_plan_signs({"provider": "anthropic", "auth": "claude", "api_base": base})
    assert not claude_plan_signs({"provider": "anthropic", "auth": "api_key"})
    assert not claude_plan_signs({"provider": "openai-responses", "auth": "claude"})
    assert not claude_plan_signs({"provider": "anthropic", "auth": "claude", "api_base": "https://gw.example/v1"})
    assert not claude_plan_signs({"provider": "anthropic", "auth": "claude", "gateway": {"api_key_env": "X"}})


def test_claude_subscription_request_uses_bearer_and_the_claude_code_identity(tmp_path, isolated_home, monkeypatch):
    auth.Store().set_anthropic_plan({"access_token": "oat-live", "refresh_token": "rt", "expires_at": time.time() + 3600})
    srv = FakeAnthropic([[text("done")]])
    try:
        h = make_session(tmp_path, srv.url, provider="anthropic", auth="claude", model="claude-opus-5-5",
                         pricing_per_token=None)
        mod = load_runtime(h)
        monkeypatch.setattr(mod, "claude_plan_signs", lambda cfg: True)   # force the oauth route onto the fake server
        assert mod.Agent(h).run() == 0
    finally:
        srv.close()

    hdr = srv.headers[0]
    assert hdr["authorization"] == "Bearer oat-live" and "x-api-key" not in hdr
    assert "oauth-2025-04-20" in hdr["anthropic-beta"]
    system = srv.requests[0]["system"]
    assert isinstance(system, list) and system[0]["text"] == providers.CLAUDE_CODE_SYSTEM_PREFIX
    assert len(system) >= 2                                            # Freehand's own prompt follows the identity
