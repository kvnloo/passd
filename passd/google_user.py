"""Google user-OAuth custody helpers (``google_user_oauth`` capability kind).

Everything here runs inside the passd custody side. The OAuth client secret,
the refresh token and the access tokens minted from them are never logged,
audited, put in errors, or returned over RPC. The agent only ever sees the
Google API response, with any token fields redacted.
"""
from __future__ import annotations

import base64
import hashlib
import http.server
import json
import re
import secrets
import socketserver
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

from . import google_sa
from .errors import PermissionDenied, ValidationError

GOOGLE_AUTH_URI = "https://accounts.google.com/o/oauth2/auth"
REFRESH_GRANT = "refresh_token"
CODE_GRANT = "authorization_code"
GRANT_FIELD = "google_user_grant"
ITEM_TYPE = "google_user_oauth"
MAX_IMPORT_STDIN = 256 * 1024
CONCEALED = "<concealed by passd>"
TOKEN_FIELDS = frozenset({"access_token", "refresh_token", "id_token"})
MAX_QUERY = 4096

_CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{8,256}$")
_REFRESH_RE = re.compile(r"^[A-Za-z0-9._~/+=-]{8,2048}$")

# Scopes that cannot change anything. Everything else reads as DANGEROUS.
_READ_ONLY_SCOPES = {
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/userinfo.profile",
}


def is_read_only_scope(scope: str) -> bool:
    return scope.endswith(".readonly") or scope in _READ_ONLY_SCOPES


# ---------- import intake ----------

def parse_client_json(value: Any) -> dict:
    """Validate a Google OAuth 'installed' (Desktop) client JSON.

    Returns {client_id, client_secret, token_uri, auth_uri}. Errors never echo
    secret material.
    """
    if isinstance(value, (bytes, bytearray)):
        value = value.decode("utf-8")
    if isinstance(value, str):
        try:
            data = json.loads(value)
        except json.JSONDecodeError:
            raise ValidationError("OAuth client JSON must be JSON") from None
    else:
        data = value
    if not isinstance(data, dict) or not isinstance(data.get("installed"), dict):
        raise ValidationError("OAuth client JSON must be a Desktop ('installed') client")
    inst = data["installed"]
    cid, secret = inst.get("client_id"), inst.get("client_secret")
    if not isinstance(cid, str) or not _CLIENT_ID_RE.fullmatch(cid):
        raise ValidationError("OAuth client JSON must carry installed.client_id")
    if not isinstance(secret, str) or not secret.strip() or any(c.isspace() for c in secret):
        raise ValidationError("OAuth client JSON must carry installed.client_secret")
    if inst.get("token_uri") != google_sa.GOOGLE_TOKEN_URI:
        raise ValidationError(f"OAuth client token_uri must be exactly {google_sa.GOOGLE_TOKEN_URI}")
    auth_uri = inst.get("auth_uri", GOOGLE_AUTH_URI)
    if auth_uri != GOOGLE_AUTH_URI:
        raise ValidationError(f"OAuth client auth_uri must be exactly {GOOGLE_AUTH_URI}")
    return {"client_id": cid, "client_secret": secret, "token_uri": inst["token_uri"], "auth_uri": auth_uri}


def parse_import_stdin(text: str) -> tuple[dict, str]:
    """Split stdin into (client JSON object, refresh token).

    Format: the client JSON document first, then the refresh token as the
    remaining text (one token, no whitespace inside).
    """
    if len(text) > MAX_IMPORT_STDIN:
        raise ValidationError("stdin intake is too large")
    text = text.lstrip()
    try:
        client, end = json.JSONDecoder().raw_decode(text)
    except json.JSONDecodeError:
        raise ValidationError("stdin must start with the OAuth client JSON") from None
    token = text[end:].strip()
    if not token:
        raise ValidationError("stdin must carry the refresh token after the client JSON")
    return parse_client_json(client), validate_refresh_token(token)


def validate_refresh_token(token: Any) -> str:
    if not isinstance(token, str) or not _REFRESH_RE.fullmatch(token):
        raise ValidationError("refresh token is missing or malformed")
    return token


def client_id_suffix(client_id: str) -> str:
    base = client_id.split(".apps.googleusercontent.com")[0]
    return "…" + base[-6:]


def build_grant(client: dict, refresh_token: str, scopes: list[str]) -> dict:
    return {
        "client_id": client["client_id"],
        "client_secret": client["client_secret"],
        "token_uri": client["token_uri"],
        "refresh_token": validate_refresh_token(refresh_token),
        "scopes": google_sa.normalize_scopes(scopes),
    }


def parse_grant(value: Any) -> dict:
    """Validate the stored custody grant (JSON text or dict)."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            raise ValidationError("google_user_oauth backing is not a stored Google user grant") from None
    if not isinstance(value, dict):
        raise ValidationError("google_user_oauth backing is not a stored Google user grant")
    client = parse_client_json({"installed": {
        "client_id": value.get("client_id"), "client_secret": value.get("client_secret"),
        "token_uri": value.get("token_uri"),
    }})
    return build_grant(client, value.get("refresh_token"), value.get("scopes"))


def public_grant_summary(grant: dict) -> dict:
    return {"client_id_suffix": client_id_suffix(grant["client_id"]), "scopes": list(grant["scopes"]), "token_uri": grant["token_uri"]}


def require_scope_subset(requested: list[str], grant: dict) -> None:
    extra = sorted(set(requested) - set(grant["scopes"]))
    if extra:
        raise ValidationError("capability scopes must be a subset of the stored grant's scopes; not granted: " + ", ".join(extra))


# ---------- token minting ----------

def refresh_request_body(grant: dict, scopes: list[str]) -> bytes:
    return urllib.parse.urlencode({
        "grant_type": REFRESH_GRANT,
        "refresh_token": grant["refresh_token"],
        "client_id": grant["client_id"],
        "client_secret": grant["client_secret"],
        "scope": " ".join(scopes),
    }).encode("ascii")


# ---------- response hygiene ----------

def redact_tokens(value: Any) -> tuple[Any, bool]:
    """Replace any access/refresh/id token field, anywhere in decoded JSON."""
    if isinstance(value, dict):
        out, changed = {}, False
        for k, v in value.items():
            if isinstance(k, str) and k.lower() in TOKEN_FIELDS and v not in (None, ""):
                out[k] = CONCEALED
                changed = True
            else:
                nv, c = redact_tokens(v)
                out[k] = nv
                changed = changed or c
        return out, changed
    if isinstance(value, list):
        items, changed = [], False
        for v in value:
            nv, c = redact_tokens(v)
            items.append(nv)
            changed = changed or c
        return items, changed
    return value, False


def scrub_response_text(text: str, literals: list[str]) -> str:
    """Return a body with token fields redacted (JSON) and literal secrets removed."""
    try:
        decoded = json.loads(text) if text.strip() else None
    except json.JSONDecodeError:
        decoded = None
    if decoded is not None:
        redacted, changed = redact_tokens(decoded)
        if changed:
            text = json.dumps(redacted, ensure_ascii=False, separators=(",", ":"))
    for lit in literals:
        if lit:
            text = text.replace(lit, CONCEALED)
    return text


# ---------- approval digest ----------

def normalize_request_target(path: str) -> str:
    """Validate a path[?query] for a user-OAuth call; the query is bound too."""
    path = str(path or "").strip()
    if len(path) > 2048 + MAX_QUERY or any(c in path for c in "\r\n#"):
        raise ValidationError("capability path must be one absolute path with an optional query and no fragment")
    return path


def _qs(path: str) -> tuple[str, dict[str, list[str]]]:
    parts = urllib.parse.urlsplit(path)
    return urllib.parse.unquote(parts.path), urllib.parse.parse_qs(parts.query, keep_blank_values=True)


def summarize_user_request(host: str, method: str, path: str, body: str | None, scopes: list[str]) -> str:
    """One-line plain-English description of a user-scoped Google call."""
    decoded, q = _qs(path)
    method = method.upper()
    danger = [s.rsplit("/", 1)[-1] for s in scopes if not is_read_only_scope(s)]
    mutating = method != "GET"
    summary = None
    if host == "gmail.googleapis.com":
        fmt = (q.get("format") or ["full"])[0]
        m = re.fullmatch(r"/gmail/v1/users/([^/]+)/messages/([^/]+)/attachments/([^/]+)", decoded)
        if method == "GET" and m:
            summary = f"download Gmail attachment {m.group(3)} of message {m.group(2)}"
        elif method == "GET" and re.fullmatch(r"/gmail/v1/users/[^/]+/messages", decoded):
            search = (q.get("q") or [""])[0]
            what = f'search "{search}"' if search else "list messages (NO search filter)"
            summary = f"read Gmail: {what} ({fmt if 'format' in q else 'ids only'})"
        elif method == "GET" and (m := re.fullmatch(r"/gmail/v1/users/[^/]+/messages/([^/]+)", decoded)):
            summary = f"read Gmail message {m.group(1)} ({fmt})"
        elif method == "GET" and (m := re.fullmatch(r"/gmail/v1/users/[^/]+/threads/([^/]+)", decoded)):
            summary = f"read Gmail thread {m.group(1)} ({fmt})"
        elif method == "GET" and decoded.endswith("/labels"):
            summary = "read Gmail label list"
        elif method == "POST" and decoded.endswith("/messages/send"):
            summary = "SEND an email as you"
        elif method == "POST" and decoded.endswith("/drafts"):
            summary = "create a Gmail draft"
        elif method == "POST" and re.search(r"/messages/[^/]+:(trash|untrash)$", decoded):
            summary = "trash/untrash a Gmail message"
        elif method == "POST" and re.search(r"/messages/[^/]+/modify$", decoded):
            summary = "MODIFY labels on a Gmail message"
        elif method == "DELETE":
            summary = "PERMANENTLY DELETE Gmail data"
    if summary is None:
        try:
            parsed = json.loads(body) if body else {}
        except json.JSONDecodeError:
            parsed = {}
        detail = f"body {len(body.encode('utf-8'))} bytes" if body else "no body"
        if isinstance(parsed, dict) and parsed:
            detail += f", fields {sorted(parsed)[:12]}"
        summary = f"{method} https://{host}{path} ({detail})"
    if danger or mutating:
        why = ("scopes " + ", ".join(sorted(danger))) if danger else f"{method} request"
        return f"DANGEROUS ({why}): {summary}"
    return summary


# ---------- installed-app loopback login (PKCE) ----------

def pkce_pair() -> tuple[str, str]:
    verifier = google_sa.b64url(secrets.token_bytes(48))
    challenge = google_sa.b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge


class _Loopback(socketserver.TCPServer):
    allow_reuse_address = True


def run_login(
    client: dict,
    scopes: list[str],
    *,
    emit_url: Callable[[str], None],
    opener=None,
    timeout: float = 300.0,
) -> tuple[str, list[str]]:
    """Run the OAuth installed-app loopback flow and return (refresh_token, granted scopes).

    Prints (via ``emit_url``) only the consent URL. The code arrives on a
    127.0.0.1 random-port redirect and is exchanged here; the caller stores the
    refresh token directly into custody. Nothing secret is emitted or raised.
    """
    scopes = google_sa.normalize_scopes(scopes)
    verifier, challenge = pkce_pair()
    state = secrets.token_urlsafe(24)
    result: dict[str, str] = {}
    done = threading.Event()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a, **kw):  # silence: the request line carries the code
            pass

        def do_GET(self):
            parts = urllib.parse.urlsplit(self.path)
            q = urllib.parse.parse_qs(parts.query)
            if parts.path != "/" or (q.get("state") or [""])[0] != state or done.is_set():
                self.send_response(400); self.end_headers(); self.wfile.write(b"passd: unexpected request")
                return
            if q.get("error"):
                result["error"] = "consent was denied or failed"
            elif (q.get("code") or [""])[0]:
                result["code"] = q["code"][0]
            else:
                result["error"] = "redirect carried no code"
            done.set()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"passd: authorization received. You can close this tab.")

    with _Loopback(("127.0.0.1", 0), Handler) as httpd:
        port = httpd.server_address[1]
        redirect_uri = f"http://127.0.0.1:{port}"
        url = client["auth_uri"] + "?" + urllib.parse.urlencode({
            "client_id": client["client_id"],
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": " ".join(scopes),
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": state,
            "access_type": "offline",
            "prompt": "consent",
        })
        thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            emit_url(url)
            if not done.wait(timeout):
                raise PermissionDenied("timed out waiting for the browser redirect")
        finally:
            httpd.shutdown()
            thread.join(5)
    if "error" in result:
        raise PermissionDenied(result["error"])
    body = urllib.parse.urlencode({
        "grant_type": CODE_GRANT,
        "code": result["code"],
        "client_id": client["client_id"],
        "client_secret": client["client_secret"],
        "code_verifier": verifier,
        "redirect_uri": redirect_uri,
    }).encode("ascii")
    req = urllib.request.Request(
        client["token_uri"], data=body, method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
    )
    opener = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=20) as resp:
            status, raw = resp.status, resp.read(google_sa.MAX_TOKEN_RESPONSE + 1)
    except urllib.error.HTTPError as exc:
        exc.close()
        raise PermissionDenied(f"Google code exchange failed with HTTP {exc.code}") from None
    except urllib.error.URLError:
        raise PermissionDenied("Google code exchange failed: network error") from None
    if status != 200 or len(raw) > google_sa.MAX_TOKEN_RESPONSE:
        raise PermissionDenied(f"Google code exchange failed with HTTP {status}")
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        raise ValidationError("Google code exchange response is not JSON") from None
    refresh = data.get("refresh_token") if isinstance(data, dict) else None
    if not refresh:
        raise ValidationError("Google did not return a refresh token (revoke prior consent and retry)")
    validate_refresh_token(refresh)
    granted = set(str(data.get("scope") or " ".join(scopes)).split())
    missing = sorted(set(scopes) - granted)
    if missing:
        raise ValidationError("consent did not grant all requested scopes: " + ", ".join(missing))
    return refresh, scopes
