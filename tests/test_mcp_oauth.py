"""OAuth sign-in for URL MCP servers, against a fake server that is its own authorization server."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from freehand import cli, mcp_oauth, session


class Fake:
    """An MCP server at /mcp whose sign-in lives at /as (RFC 9728 + RFC 8414 + RFC 7591 + PKCE)."""

    def __init__(self, metadata: bool = True) -> None:
        self.valid = set()
        self.refresh_ok = True
        self.registered: list[dict] = []
        self.authorize: list[dict] = []
        self.tokens: list[dict] = []
        self.seen_auth: list[str | None] = []
        self.issued = 0
        self.challenges: dict[str, str] = {}
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def answer(self, status, body=None, extra=None):
                raw = json.dumps(body).encode() if body is not None else b""
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                url = urllib.parse.urlsplit(self.path)
                if not metadata:
                    if url.path == "/authorize":
                        return fake.do_authorize(self, url)
                    return self.answer(404, {"error": "not_found"})
                if url.path == "/.well-known/oauth-protected-resource/mcp":
                    return self.answer(200, {"resource": fake.base + "/mcp",
                                             "authorization_servers": [fake.base + "/as"]})
                if url.path == "/.well-known/oauth-authorization-server/as":
                    return self.answer(200, {"issuer": fake.base + "/as",
                                             "authorization_endpoint": fake.base + "/as/authorize",
                                             "token_endpoint": fake.base + "/as/token",
                                             "registration_endpoint": fake.base + "/as/register",
                                             "code_challenge_methods_supported": ["S256"]})
                if url.path == "/as/authorize":
                    return fake.do_authorize(self, url)
                self.answer(404, {"error": "not_found"})

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                path = urllib.parse.urlsplit(self.path).path
                if path == "/mcp":
                    auth = self.headers.get("Authorization")
                    fake.seen_auth.append(auth)
                    if not auth or auth.removeprefix("Bearer ") not in fake.valid:
                        meta = fake.base + "/.well-known/oauth-protected-resource/mcp"
                        return self.answer(401, {"error": "unauthorized"}, {
                            "WWW-Authenticate": f'Bearer resource_metadata="{meta}", scope="read write"'})
                    m = json.loads(raw)
                    if m["method"] == "initialize":
                        return self.answer(200, {"jsonrpc": "2.0", "id": m["id"], "result": {
                            "protocolVersion": "2025-06-18", "capabilities": {}}})
                    if "id" not in m:
                        return self.answer(202)
                    return self.answer(200, {"jsonrpc": "2.0", "id": m["id"], "result": {"tools": [
                        {"name": "search", "description": "Search."}]}})
                if path.endswith("/register"):
                    body = json.loads(raw)
                    fake.registered.append(body)
                    return self.answer(201, {"client_id": f"client-{len(fake.registered)}", **body})
                if path.endswith("/token"):
                    form = {k: v[0] for k, v in urllib.parse.parse_qs(raw.decode()).items()}
                    fake.tokens.append(form)
                    if form["grant_type"] == "authorization_code":
                        sent = fake.authorize[-1]
                        digest = hashlib.sha256(form["code_verifier"].encode()).digest()
                        want = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
                        if (form["code"] != "code-1" or want != sent["code_challenge"]
                                or form["redirect_uri"] != sent["redirect_uri"]
                                or form["client_id"] != sent["client_id"]):
                            return self.answer(400, {"error": "invalid_grant"})
                    elif not fake.refresh_ok or form.get("refresh_token") != f"refresh-{fake.issued}":
                        return self.answer(400, {"error": "invalid_grant", "error_description": "revoked"})
                    fake.issued += 1
                    token = f"tok-{fake.issued}"
                    fake.valid = {token}
                    return self.answer(200, {"access_token": token, "token_type": "Bearer", "expires_in": 3600,
                                             "refresh_token": f"refresh-{fake.issued}"})
                self.answer(404, {"error": "not_found"})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def do_authorize(self, handler, url):
        q = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
        self.authorize.append(q)
        target = q["redirect_uri"] + "?" + urllib.parse.urlencode({"code": "code-1", "state": q["state"]})
        handler.send_response(302)
        handler.send_header("Location", target)
        handler.send_header("Content-Length", "0")
        handler.end_headers()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def browser(page):
    """The person approving the sign-in: follow the authorization page's redirect back to Freehand."""
    urllib.request.urlopen(page, timeout=10).read()


@pytest.fixture()
def fake(monkeypatch, capsys):
    server = Fake()
    monkeypatch.setattr("webbrowser.open", browser)
    assert cli.main(["mcp", "add", "docs", "--url", server.base + "/mcp"]) == 0
    capsys.readouterr()
    yield server
    server.close()


def saved():
    return mcp_oauth.load()


def test_a_server_that_needs_a_sign_in_says_how_to_sign_in(fake, capsys):
    assert cli.main(["mcp", "tools", "docs"]) == 1
    err = capsys.readouterr().err
    assert "HTTP 401" in err and "it needs a sign-in: run `freehand mcp login docs`" in err


def test_login_discovers_registers_signs_in_with_pkce_and_the_tools_answer(fake, capsys):
    assert cli.main(["mcp", "login", "docs"]) == 0
    out = capsys.readouterr().out
    assert "Signed in to docs." in out and fake.base + "/as/authorize?" in out
    reg = fake.registered[0]
    assert reg["token_endpoint_auth_method"] == "none" and reg["redirect_uris"][0].startswith("http://127.0.0.1:")
    ask = fake.authorize[0]
    assert ask["code_challenge_method"] == "S256" and ask["resource"] == fake.base + "/mcp"
    assert ask["scope"] == "read write" and ask["client_id"] == "client-1"
    assert fake.tokens[0]["resource"] == fake.base + "/mcp"
    path = mcp_oauth._path()
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600
    assert "tok-1" not in json.dumps(session.load_settings())       # tokens never go into config.json
    assert cli.main(["mcp", "list"]) == 0 and "(signed in)" in capsys.readouterr().out
    assert cli.main(["mcp", "tools", "docs"]) == 0 and capsys.readouterr().out == "search  Search.\n"
    assert fake.seen_auth[-1] == "Bearer tok-1"
    # Signing in again reuses the registered client on its registered redirect port.
    assert cli.main(["mcp", "login", "docs", "--no-browser", "--wait", "0.5"]) == 1
    assert len(fake.registered) == 1
    capsys.readouterr()


def test_a_rejected_token_is_refreshed_once_and_the_call_goes_through(fake, capsys):
    assert cli.main(["mcp", "login", "docs"]) == 0
    fake.valid = set()                                # the server dropped tok-1 early
    assert cli.main(["mcp", "tools", "docs"]) == 0
    assert fake.tokens[-1]["grant_type"] == "refresh_token" and fake.seen_auth[-1] == "Bearer tok-2"
    rec = next(iter(saved().values()))
    assert rec["access_token"] == "tok-2" and rec["refresh_token"] == "refresh-2"
    capsys.readouterr()


def test_a_token_near_expiry_is_refreshed_before_it_is_sent(fake, capsys):
    assert cli.main(["mcp", "login", "docs"]) == 0
    servers = saved()
    next(iter(servers.values()))["expires_at"] = time.time() + 5
    mcp_oauth._save(servers)
    assert cli.main(["mcp", "tools", "docs"]) == 0
    assert all(a == "Bearer tok-2" for a in fake.seen_auth[-3:]) and "Bearer tok-1" not in fake.seen_auth
    capsys.readouterr()


def test_a_refused_refresh_asks_for_a_new_sign_in_and_logout_forgets(fake, capsys):
    assert cli.main(["mcp", "login", "docs"]) == 0
    fake.valid, fake.refresh_ok = set(), False
    capsys.readouterr()
    assert cli.main(["mcp", "tools", "docs"]) == 1
    assert "its sign-in has expired: run `freehand mcp login docs`" in capsys.readouterr().err
    assert "refresh_token" not in next(iter(saved().values()))
    assert cli.main(["mcp", "logout", "docs"]) == 0 and "Signed out of docs." in capsys.readouterr().out
    assert saved() == {}


def test_a_configured_authorization_header_keeps_oauth_out(fake, capsys):
    assert cli.main(["mcp", "add", "raw", "--url", fake.base + "/mcp", "--header", "Authorization=Bearer x"]) == 0
    assert cli.main(["mcp", "tools", "raw"]) == 1
    err = capsys.readouterr().err
    assert "HTTP 401" in err and "login" not in err


def test_a_command_server_cannot_sign_in(fake, capsys, tmp_path):
    assert cli.main(["mcp", "add", "local", "--", "true"]) == 0
    assert cli.main(["mcp", "login", "local"]) == 2
    assert "only a server reached by URL signs in" in capsys.readouterr().err


def test_a_2025_03_26_server_without_metadata_uses_its_origin_s_default_endpoints():
    server = Fake(metadata=False)
    try:
        found = mcp_oauth.discover(server.base + "/mcp", "Bearer")
    finally:
        server.close()
    assert found["authorization_endpoint"] == server.base + "/authorize"
    assert found["token_endpoint"] == server.base + "/token"
    assert found["registration_endpoint"] == server.base + "/register"
    assert found["resource"] == server.base + "/mcp"


def test_the_bearer_challenge_is_parsed():
    got = mcp_oauth.challenge('Bearer error="invalid_token", resource_metadata="https://x/.well-known/a",'
                              ' scope="a b"')
    assert got == {"error": "invalid_token", "resource_metadata": "https://x/.well-known/a", "scope": "a b"}
    assert mcp_oauth.challenge(None) == {} and mcp_oauth.challenge("Basic realm=x") == {}
    assert mcp_oauth.key("HTTPS://Example.com/mcp/#frag") == "https://example.com/mcp"
