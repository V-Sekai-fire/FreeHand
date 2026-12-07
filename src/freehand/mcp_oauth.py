"""OAuth for MCP servers reached over HTTP, as the MCP authorization spec (2025-06-18) describes it.

A server that wants a sign-in answers 401 with `WWW-Authenticate: Bearer resource_metadata="..."`. `freehand mcp login
NAME` follows that to the protected resource metadata (RFC 9728) and the authorization server's metadata (RFC 8414,
or OpenID discovery), registers Freehand as a public client when the server allows it (RFC 7591), and signs in in the
browser with PKCE through a loopback redirect, naming the server as the token's audience (RFC 8707). Servers written
to the 2025-03-26 spec publish no resource metadata; their own origin is then the authorization server, with
/authorize, /token and /register as the default endpoints.

Tokens are kept in ~/.freehand/mcp-auth.json (0600), one record per server URL, and refreshed when near expiry, so
`freehand mcp tools` and `call` keep working from bash without a person present. Standard library only.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Iterator

from freehand import __version__
from freehand.runtime import auth

try:
    import fcntl
except ImportError:                                  # Windows: refreshes are not serialized across processes
    fcntl = None  # type: ignore[assignment]

CALLBACK_PATH = "/callback"
REFRESH_MARGIN_S = 60
TIMEOUT_S = 30.0
CLIENT_NAME = "Freehand"


class OAuthError(Exception):
    """A sign-in, discovery or refresh problem, in words for whoever ran the command."""


# ---- token file --------------------------------------------------------------------------------------------------- #
def _path() -> Path:
    return auth.home() / "mcp-auth.json"


def key(url: str) -> str:
    """The server's canonical URL: scheme and host in lower case, no fragment, no trailing slash."""
    u = urllib.parse.urlsplit(url.strip())
    return urllib.parse.urlunsplit((u.scheme.lower(), u.netloc.lower(), u.path.rstrip("/"), u.query, ""))


def load() -> dict[str, Any]:
    try:
        data = json.loads(_path().read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError):
        return {}
    servers = data.get("servers") if isinstance(data, dict) else None
    return {k: v for k, v in servers.items() if isinstance(v, dict)} if isinstance(servers, dict) else {}


def _save(servers: dict[str, Any]) -> None:
    path = _path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps({"servers": servers}, indent=1) + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    os.chmod(path, 0o600)


@contextlib.contextmanager
def _locked() -> Iterator[None]:
    """Refresh tokens can rotate: two processes refreshing at once would leave one holding a dead token."""
    root = auth.home()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    with open(root / "mcp-auth.lock", "a") as f:
        if fcntl:
            fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield
        finally:
            if fcntl:
                fcntl.flock(f, fcntl.LOCK_UN)


def record(url: str) -> dict[str, Any] | None:
    return load().get(key(url))


def signed_in(url: str) -> bool:
    found = record(url)
    return bool(found and (found.get("access_token") or found.get("refresh_token")))


def logout(url: str) -> bool:
    with _locked():
        servers = load()
        if servers.pop(key(url), None) is None:
            return False
        _save(servers)
        return True


# ---- HTTP helpers ------------------------------------------------------------------------------------------------- #
def _request(url: str, *, form: dict[str, str] | None = None, body: dict[str, Any] | None = None,
             headers: dict[str, str] | None = None, timeout: float = TIMEOUT_S) -> dict[str, Any]:
    data = (urllib.parse.urlencode(form).encode() if form is not None else
            json.dumps(body).encode() if body is not None else None)
    kind = ({"Content-Type": "application/x-www-form-urlencoded"} if form is not None else
            {"Content-Type": "application/json"} if body is not None else {})
    req = urllib.request.Request(url, data=data, method="POST" if data is not None else "GET", headers={
        "Accept": "application/json", "User-Agent": f"freehand/{__version__}", **kind, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
    parsed = json.loads(raw) if raw.strip() else {}
    if not isinstance(parsed, dict):
        raise ValueError("not a JSON object")
    return parsed


def _get_json(url: str, timeout: float) -> dict[str, Any] | None:
    """A metadata document, or None when it is not there (any HTTP error, or something that is not JSON)."""
    try:
        return _request(url, timeout=timeout)
    except urllib.error.HTTPError:
        return None
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None


def _http_error(exc: urllib.error.HTTPError) -> str:
    body = exc.read().decode("utf-8", "replace")
    code = auth.error_code(body)
    try:
        desc = json.loads(body).get("error_description")
    except (ValueError, AttributeError):
        desc = None
    return f"HTTP {exc.code}" + (f", {code}" if code else "") + (f": {desc}" if desc else "")


def challenge(header: str | None) -> dict[str, str]:
    """The parameters of a `Bearer` WWW-Authenticate challenge (resource_metadata, scope, error)."""
    if not header:
        return {}
    at = header.lower().find("bearer")
    if at < 0:
        return {}
    pairs = re.findall(r'([A-Za-z_][A-Za-z0-9_-]*)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^\s,]+))', header[at + 6:])
    return {name.lower(): (quoted.replace('\\"', '"') if quoted else bare) for name, quoted, bare in pairs}


def probe(url: str, timeout: float = TIMEOUT_S) -> str | None:
    """Ask the server to start a session without a token; its 401 says where to sign in. Returns the
    WWW-Authenticate header, or None when the server did not ask for one."""
    hello = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": {"name": "freehand", "version": __version__}}}
    req = urllib.request.Request(url, data=json.dumps(hello).encode(), method="POST", headers={
        "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
        "User-Agent": f"freehand/{__version__}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout):
            return None
    except urllib.error.HTTPError as exc:
        return exc.headers.get("WWW-Authenticate") or ("Bearer" if exc.code == 401 else None)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise OAuthError(f"could not reach {url} ({getattr(exc, 'reason', exc)})") from None


# ---- discovery ---------------------------------------------------------------------------------------------------- #
def _origin(url: str) -> tuple[str, str]:
    u = urllib.parse.urlsplit(url)
    return f"{u.scheme}://{u.netloc}", u.path.rstrip("/")


def discover(url: str, www_authenticate: str | None = None, timeout: float = TIMEOUT_S) -> dict[str, Any]:
    """Where and how to sign in to the server at *url*: the authorization server's endpoints, the resource to name,
    and the scope to ask for."""
    params = challenge(www_authenticate)
    origin, path = _origin(url)
    candidates = [params["resource_metadata"]] if params.get("resource_metadata") else []
    if path:
        candidates.append(f"{origin}/.well-known/oauth-protected-resource{path}")
    candidates.append(f"{origin}/.well-known/oauth-protected-resource")
    resource_meta = None
    for candidate in candidates:
        found = _get_json(candidate, timeout)
        if found and isinstance(found.get("authorization_servers"), list) and found["authorization_servers"]:
            resource_meta = found
            break
    issuer = str(resource_meta["authorization_servers"][0]) if resource_meta else origin
    i_origin, i_path = _origin(issuer)
    docs = ([f"{i_origin}/.well-known/oauth-authorization-server{i_path}",
             f"{i_origin}/.well-known/openid-configuration{i_path}",
             f"{i_origin}{i_path}/.well-known/openid-configuration"] if i_path else
            [f"{i_origin}/.well-known/oauth-authorization-server", f"{i_origin}/.well-known/openid-configuration"])
    meta = None
    for doc in docs:
        found = _get_json(doc, timeout)
        if found and found.get("authorization_endpoint") and found.get("token_endpoint"):
            meta = found
            break
    if meta is None:
        if resource_meta is not None:
            raise OAuthError(f"the authorization server {issuer} publishes no metadata")
        meta = {"issuer": issuer, "authorization_endpoint": f"{i_origin}/authorize",
                "token_endpoint": f"{i_origin}/token", "registration_endpoint": f"{i_origin}/register"}
    methods = meta.get("code_challenge_methods_supported")
    if isinstance(methods, list) and methods and "S256" not in methods:
        raise OAuthError(f"the authorization server {issuer} does not support PKCE with S256")
    scope = params.get("scope") or " ".join(map(str, (resource_meta or {}).get("scopes_supported") or []))
    return {"issuer": str(meta.get("issuer") or issuer),
            "authorization_endpoint": str(meta["authorization_endpoint"]),
            "token_endpoint": str(meta["token_endpoint"]),
            "registration_endpoint": str(meta.get("registration_endpoint") or ""),
            "token_auth_methods": list(meta.get("token_endpoint_auth_methods_supported") or []),
            "resource": str((resource_meta or {}).get("resource") or key(url)), "scope": scope}


def register(found: dict[str, Any], redirect_uri: str, timeout: float = TIMEOUT_S) -> dict[str, Any]:
    """Dynamic client registration as a public client for this redirect URI."""
    if not found.get("registration_endpoint"):
        raise OAuthError("the authorization server does not let clients register themselves; "
                         "give a client ID registered there with `--client-id`")
    try:
        client = _request(found["registration_endpoint"], body={
            "client_name": CLIENT_NAME, "redirect_uris": [redirect_uri], "grant_types": [
                "authorization_code", "refresh_token"], "response_types": ["code"],
            "token_endpoint_auth_method": "none", **({"scope": found["scope"]} if found.get("scope") else {})},
            timeout=timeout)
    except urllib.error.HTTPError as exc:
        raise OAuthError(f"client registration failed ({_http_error(exc)})") from None
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise OAuthError(f"client registration failed ({exc.__class__.__name__})") from None
    if not client.get("client_id"):
        raise OAuthError("client registration returned no client_id")
    return {"client_id": str(client["client_id"]), "client_secret": str(client.get("client_secret") or ""),
            "token_auth": str(client.get("token_endpoint_auth_method") or
                              ("client_secret_basic" if client.get("client_secret") else "none"))}


# ---- browser sign-in ---------------------------------------------------------------------------------------------- #
class _Callback:
    """Loopback listener for the browser's redirect, started before the browser opens."""

    def __init__(self, state: str, port: int = 0) -> None:
        self.state, self.result, self.done = state, {}, threading.Event()
        cb = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None:
                pass

            def _page(self, status: int, text: str) -> None:
                body = (f"<!doctype html><meta charset=utf-8><title>Freehand</title>"
                        f"<body style='font-family:system-ui;padding:3em'><p>{text}</p></body>").encode()
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                url = urllib.parse.urlsplit(self.path)
                if url.path != CALLBACK_PATH:
                    self._page(404, "Not found.")
                    return
                q = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
                if q.get("state") != cb.state:
                    self._page(400, "This link does not match the pending Freehand sign-in.")
                    return
                if q.get("error"):
                    self._page(400, "The server was not connected. You can close this window.")
                elif not q.get("code"):
                    self._page(400, "The callback did not contain an authorization code.")
                    q = {"error": "missing_code"}
                else:
                    self._page(200, "Signed in. You can close this window and return to the terminal.")
                cb.result = q
                cb.done.set()

        try:
            self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        except OSError:
            if port == 0:
                raise
            self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def redirect_uri(self) -> str:
        return f"http://127.0.0.1:{self.port}{CALLBACK_PATH}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _token_request(rec: dict[str, Any], fields: dict[str, str], timeout: float) -> dict[str, Any]:
    fields = {**fields, "client_id": rec["client_id"]}
    headers: dict[str, str] = {}
    secret = rec.get("client_secret")
    if secret and rec.get("token_auth") == "client_secret_basic":
        pair = f"{urllib.parse.quote(rec['client_id'], safe='')}:{urllib.parse.quote(secret, safe='')}"
        headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
    elif secret:
        fields["client_secret"] = secret
    if rec.get("resource"):
        fields["resource"] = rec["resource"]
    return _request(rec["token_endpoint"], form=fields, headers=headers, timeout=timeout)


def _apply(rec: dict[str, Any], token: dict[str, Any]) -> None:
    if not token.get("access_token"):
        raise OAuthError("the token response has no access_token")
    rec["access_token"] = str(token["access_token"])
    if token.get("refresh_token"):                  # a server that does not rotate keeps the old one valid
        rec["refresh_token"] = str(token["refresh_token"])
    rec["expires_at"] = time.time() + float(token["expires_in"]) if token.get("expires_in") else None
    if token.get("scope"):
        rec["granted_scope"] = str(token["scope"])
    rec["saved_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def login(url: str, *, client_id: str | None = None, client_secret: str | None = None, scope: str | None = None,
          open_browser: Callable[[str], Any] | None = webbrowser.open, notify: Callable[[str], Any] = print,
          wait_s: float = 600, timeout: float = TIMEOUT_S) -> dict[str, Any]:
    """Sign in to the MCP server at *url* in the browser and keep its tokens. Returns the saved record."""
    found = discover(url, probe(url, timeout), timeout)
    if scope is not None:
        found["scope"] = scope
    old = record(url) or {}
    same_server = old.get("token_endpoint") == found["token_endpoint"]
    state = auth.b64url(secrets.token_bytes(24))
    # Registered redirect URIs must match exactly, so come back on the port the client was registered with.
    cb = _Callback(state, int(old.get("port") or 0) if same_server and not client_id else 0)
    try:
        if client_id:
            client = {"client_id": client_id, "client_secret": client_secret or "",
                      "token_auth": "client_secret_post" if client_secret else "none"}
        elif same_server and old.get("client_id") and old.get("redirect_uri") == cb.redirect_uri:
            client = {k: old.get(k) or "" for k in ("client_id", "client_secret", "token_auth")}
        else:
            client = register(found, cb.redirect_uri, timeout)
        verifier = auth.b64url(secrets.token_bytes(32))
        params = {"response_type": "code", "client_id": client["client_id"], "redirect_uri": cb.redirect_uri,
                  "state": state, "code_challenge": auth.b64url(hashlib.sha256(verifier.encode()).digest()),
                  "code_challenge_method": "S256", "resource": found["resource"],
                  **({"scope": found["scope"]} if found.get("scope") else {})}
        endpoint = found["authorization_endpoint"]
        page = endpoint + ("&" if "?" in endpoint else "?") + urllib.parse.urlencode(params)
        notify(f"Open this page to sign in (Freehand waits for the redirect to {cb.redirect_uri}):\n{page}")
        if open_browser:
            try:
                open_browser(page)
            except Exception:                         # noqa: BLE001 - no browser here: the printed link still works
                pass
        if not cb.done.wait(wait_s):
            raise OAuthError(f"no sign-in arrived within {wait_s:g} seconds")
        answer = cb.result
    finally:
        cb.close()
    if answer.get("error"):
        raise OAuthError("the sign-in was refused: " + " ".join(
            filter(None, [answer.get("error"), answer.get("error_description")])))
    rec = {"url": key(url), "issuer": found["issuer"], "token_endpoint": found["token_endpoint"],
           "resource": found["resource"], "scope": found.get("scope") or "", "redirect_uri": cb.redirect_uri,
           "port": cb.port, **client}
    try:
        token = _token_request(rec, {"grant_type": "authorization_code", "code": answer["code"],
                                     "redirect_uri": cb.redirect_uri, "code_verifier": verifier}, timeout)
    except urllib.error.HTTPError as exc:
        raise OAuthError(f"the code exchange failed ({_http_error(exc)})") from None
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise OAuthError(f"the code exchange failed ({exc.__class__.__name__})") from None
    _apply(rec, token)
    with _locked():
        servers = load()
        servers[key(url)] = rec
        _save(servers)
    return rec


# ---- tokens for requests ------------------------------------------------------------------------------------------ #
def access_token(url: str, timeout: float = TIMEOUT_S) -> str | None:
    """The token to send to the server at *url*, refreshed when near expiry; None when there is no sign-in."""
    rec = record(url)
    if not rec or not rec.get("access_token"):
        return refresh(url, timeout) if rec and rec.get("refresh_token") else None
    expires = rec.get("expires_at")
    if expires and float(expires) - REFRESH_MARGIN_S < time.time() and rec.get("refresh_token"):
        return refresh(url, timeout, seen=rec["access_token"]) or None
    return str(rec["access_token"])


def refresh(url: str, timeout: float = TIMEOUT_S, seen: str | None = None) -> str | None:
    """A new access token from the refresh token; None when there is none or the server no longer accepts it
    (the person has to sign in again). *seen* is the token that failed: another process may have replaced it."""
    with _locked():
        servers = load()
        rec = servers.get(key(url))
        if not rec or not rec.get("refresh_token"):
            return None
        if seen and rec.get("access_token") and rec["access_token"] != seen:
            return str(rec["access_token"])
        try:
            token = _token_request(rec, {"grant_type": "refresh_token", "refresh_token": rec["refresh_token"]},
                                   timeout)
        except urllib.error.HTTPError as exc:
            if exc.code in (400, 401):                 # invalid_grant and kin: the sign-in is over
                for field in ("access_token", "refresh_token", "expires_at"):
                    rec.pop(field, None)
                _save(servers)
                return None
            raise OAuthError(f"token refresh failed ({_http_error(exc)})") from None
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise OAuthError(f"token refresh failed ({exc.__class__.__name__})") from None
        _apply(rec, token)
        _save(servers)
        return str(rec["access_token"])
