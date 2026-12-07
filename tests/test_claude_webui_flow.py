"""The Claude Pro/Max subscription through the web/desktop surface: it can be saved, signed into with the paste-code
flow, listed as a credential, chosen as the default, and signed out — parity with the ChatGPT subscription.

Regression: `validate_advanced` once omitted "claude" from the auth allow-list, so the Claude sign-in preset the
page already offered could never be saved ("Unknown authentication method."), and the server had no claude sign-in."""
from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request

import pytest

from freehand import connections, server, session
from freehand.runtime import auth, providers
from freehand.workbench import WorkbenchError, validate_advanced


class Client:
    def __init__(self, tmp_path):
        tmp_path.mkdir(exist_ok=True)
        self.httpd, self.hub = server.make_server(tmp_path)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def request(self, path, body=None):
        send = {"Authorization": f"Bearer {self.hub.token}"}
        if body is not None:
            send["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=None if body is None else json.dumps(body).encode(),
                                     headers=send, method="GET" if body is None else "POST")
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            return exc.code, json.loads(raw) if raw.startswith(b"{") else {"text": raw.decode()}

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture()
def client(tmp_path):
    c = Client(tmp_path)
    yield c
    c.close()


def test_validate_accepts_the_claude_subscription_connection():
    # The core regression: the advanced validator must allow auth "claude".
    validate_advanced({"auth": "claude"})
    assert connections.validate({"provider": "anthropic", "auth": "claude"}) == {
        "provider": "anthropic", "auth": "claude"}
    # ...and still refuse it where a subscription token must never go.
    for bad in ({"provider": "openai-responses", "auth": "claude"},
                {"provider": "anthropic", "auth": "claude", "gateway": {"api_key_env": "X"}},
                {"provider": "anthropic", "auth": "claude", "api_base": "https://gw.example/v1"}):
        with pytest.raises(WorkbenchError):
            connections.validate(bad)


def test_credentials_list_the_claude_subscription_as_a_primary_row(client):
    _status, shown = client.request("/api/settings")
    claude = next(c for c in shown["credentials"] if c["id"] == "claude")
    assert claude["primary"] and claude["provider"] == providers.ANTHROPIC and not claude["present"]


def test_webui_claude_sign_in_opens_the_browser_takes_a_pasted_code_and_saves_the_plan(client, monkeypatch):
    seen = {}

    def fake_login(store, *, open_browser, notify=lambda _s: None, read_code, timeout=60):
        open_browser("https://claude.ai/oauth/authorize?client_id=x&state=s")
        seen["code"] = read_code()
        record = {"access_token": "oat", "refresh_token": "rt", "expires_at": time.time() + 3600}
        store.set_anthropic_plan(record)
        return record

    monkeypatch.setattr(auth, "anthropic_login", fake_login)

    status, started = client.request("/api/login", {"service": "claude"})
    assert status == 200
    signin = started["signin"]
    assert signin["service"] == "claude" and signin["awaiting_code"] and signin["url"].startswith("https://claude.ai/")
    assert not signin["done"]

    status, finished = client.request("/api/login", {"service": "claude", "code": "the-pasted-code"})
    assert status == 200 and finished["signin"]["done"] and not finished["signin"]["error"]
    assert seen["code"] == "the-pasted-code"
    assert auth.Store().has_anthropic_login()

    # It now shows as present, and becomes the default on an Anthropic connection with auth "claude".
    _status, shown = client.request("/api/settings")
    assert next(c for c in shown["credentials"] if c["id"] == "claude")["present"]


def test_webui_submit_without_a_pending_sign_in_is_a_clean_error(client):
    status, body = client.request("/api/login", {"service": "claude", "code": "x"})
    assert status == 400 and "waiting for a code" in body.get("error", body.get("text", ""))


def test_use_service_claude_and_sign_out(client, monkeypatch):
    monkeypatch.setattr(auth, "anthropic_login", lambda store, **k: store.set_anthropic_plan(
        {"access_token": "oat", "refresh_token": "rt", "expires_at": time.time() + 3600}))
    client.request("/api/login", {"service": "claude"})
    client.request("/api/login", {"service": "claude", "code": "c"})
    assert auth.Store().has_anthropic_login()

    status, _ = client.request("/api/provider", {"service": "claude"})
    assert status == 200
    saved = session.read_settings()
    assert saved["provider"] == providers.ANTHROPIC and saved["auth"] == "claude"

    status, _ = client.request("/api/logout", {"service": "claude"})
    assert status == 200 and not auth.Store().has_anthropic_login()
