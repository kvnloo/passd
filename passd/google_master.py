"""Keyless Google master: one user grant that only ever mints scoped children.

Everything here is policy and parsing; the network calls live in service.py.
The master (a ``google_user_oauth`` custody item with ``role: master``) is never
usable for a raw API call. A capability backed by it must declare a mint mode:

* ``downscope``     refresh the master with a narrower ``scope`` (no cloud-platform)
* ``impersonate``   master token -> iamcredentials ``generateAccessToken`` for a
                    service account, then use that child token on the API host
* ``mint_api_key``  impersonated minter token creates a *restricted* API key that
                    passd tracks, stores in custody, and deletes at expiry
* ``mint_sa_key``   the same for a service-account JSON key (explicit opt-in)

No service-account private key exists anywhere in this design except for the
optional, flagged, TTL-bound ``mint_sa_key`` artifact. Child tokens are
short-lived, in-memory and per-lease. Nothing in here ever sees a token value.
"""
from __future__ import annotations

import json
import re
import urllib.parse
from typing import Any

from . import google_sa
from .errors import PermissionDenied, ValidationError

MASTER_ROLE = "master"
IAMCRED_HOST = "iamcredentials.googleapis.com"
APIKEYS_HOST = "apikeys.googleapis.com"
IAM_HOST = "iam.googleapis.com"
CLOUD_PLATFORM = google_sa.GOOGLE_SCOPE_PREFIX + "cloud-platform"
MINT_MODES = ("none", "downscope", "impersonate", "mint_api_key", "mint_sa_key")
KEY_MODES = ("mint_api_key", "mint_sa_key")
IMPERSONATING_MODES = ("impersonate", "mint_api_key", "mint_sa_key")
MAX_CHILD_LIFETIME = 60  # one approved call: a minted child token lives one minute, never 1h
GOOGLE_MAX_USES = 1  # every Google approval is good for exactly one request
GOOGLE_MAX_APPROVAL_WINDOW = 600  # seconds the approved single use may wait to be called
MIN_KEY_TTL = 60
MAX_KEY_TTL = 30 * 86400
SWEEP_TOKEN_LIFETIME = 300
# The master's own access token may only ever be sent to these hosts.
MASTER_TOKEN_HOSTS = frozenset({google_sa.GOOGLE_TOKEN_HOST, IAMCRED_HOST})

_SA_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]@[a-z][a-z0-9-]{4,28}[a-z0-9]\.iam\.gserviceaccount\.com$")
_API_KEYS_CREATE = re.compile(r"^/v2/projects/[^/]+/locations/global/keys$")
_API_KEYS_STRING = re.compile(r"^/v2/projects/[^/]+/locations/global/keys/([^/]+)/keyString$")
_OPERATION_PATH = re.compile(r"^/v2/operations/([^/]+)$")
_SA_KEYS_CREATE = re.compile(r"^/v1/projects/[^/]+/serviceAccounts/([^/]+)/keys$")
API_KEY_NAME = re.compile(r"^projects/[^/]+/locations/global/keys/[^/]+$")
SA_KEY_NAME = re.compile(r"^projects/[^/]+/serviceAccounts/[^/]+/keys/[^/]+$")
OPERATION_NAME = re.compile(r"^operations/[^/]+$")


# ---------- roles and policy ----------

def is_master(item_payload: dict | None) -> bool:
    fields = (item_payload or {}).get("fields") or {}
    return fields.get("role") == MASTER_ROLE


def normalize_role(role: Any) -> str | None:
    if role in (None, ""):
        return None
    if role != MASTER_ROLE:
        raise ValidationError(f"role must be {MASTER_ROLE!r} when given")
    return MASTER_ROLE


def is_broad_scope(scope: str) -> bool:
    return scope == CLOUD_PLATFORM


def normalize_target_sa(value: Any) -> str:
    sa = str(value or "").strip().lower()
    if not sa.endswith(".iam.gserviceaccount.com") or not _SA_RE.fullmatch(sa):
        raise ValidationError("target_service_account must be a service-account email ending in .iam.gserviceaccount.com")
    return sa


def normalize_mint(raw: dict, scopes: list[str]) -> dict:
    """Validate the mint declaration of a capability definition."""
    mode = str(raw.get("mint") or "none").strip()
    if mode not in MINT_MODES:
        raise ValidationError(f"mint must be one of {list(MINT_MODES)}")
    flags = {k: raw.get(k, False) for k in ("allow_broad_scope", "allow_sa_key")}
    for k, v in flags.items():
        if not isinstance(v, bool):
            raise ValidationError(f"{k} must be a boolean")
    if mode == "none":
        if raw.get("target_service_account") or raw.get("key_ttl_seconds") or any(flags.values()):
            raise ValidationError("target_service_account, key_ttl_seconds and allow_* flags need a mint mode")
        return {"mode": "none"}
    mint: dict[str, Any] = {"mode": mode}
    if mode == "downscope":
        if raw.get("target_service_account") or raw.get("key_ttl_seconds") or any(flags.values()):
            raise ValidationError("downscope takes no service account, key TTL or allow_* flags")
        if any(is_broad_scope(s) for s in scopes):
            raise ValidationError("downscope refuses cloud-platform; cloud work must go through impersonation")
        return mint
    mint["target_service_account"] = normalize_target_sa(raw.get("target_service_account"))
    broad = any(is_broad_scope(s) for s in scopes)
    if broad and not flags["allow_broad_scope"]:
        raise ValidationError("cloud-platform for a minted child token needs explicit allow_broad_scope (--allow-broad-scope)")
    mint["allow_broad_scope"] = bool(flags["allow_broad_scope"])
    if mode == "impersonate":
        if raw.get("key_ttl_seconds") or flags["allow_sa_key"]:
            raise ValidationError("impersonate takes no key TTL or allow_sa_key")
        return mint
    ttl = raw.get("key_ttl_seconds")
    if not isinstance(ttl, int) or isinstance(ttl, bool) or not MIN_KEY_TTL <= ttl <= MAX_KEY_TTL:
        raise ValidationError(f"{mode} needs key_ttl_seconds between {MIN_KEY_TTL} and {MAX_KEY_TTL} (minted keys are always temporary)")
    mint["key_ttl_seconds"] = ttl
    if mode == "mint_sa_key":
        if not flags["allow_sa_key"]:
            raise ValidationError("minting a service-account JSON key needs explicit allow_sa_key (--allow-sa-key)")
        mint["allow_sa_key"] = True
    elif flags["allow_sa_key"]:
        raise ValidationError("allow_sa_key only applies to mint_sa_key")
    return mint


def validate_definition_shape(mint: dict, hosts: list[str], methods: list[str], prefixes: list[str]) -> None:
    mode = mint["mode"]
    if mode == "none":
        return
    if IAMCRED_HOST in hosts:
        raise ValidationError("a minted-token capability may not target iamcredentials.googleapis.com")
    if mode == "mint_api_key":
        if hosts != [APIKEYS_HOST] or not set(methods) <= {"GET", "POST"}:
            raise ValidationError(f"mint_api_key capabilities target only {APIKEYS_HOST} with GET/POST (deletion is passd's sweep)")
        if not all(p.startswith("/v2/projects/") or p.startswith("/v2/operations") for p in prefixes):
            raise ValidationError("mint_api_key path prefixes must be under /v2/projects/ or /v2/operations")
    if mode == "mint_sa_key":
        if hosts != [IAM_HOST] or methods != ["POST"]:
            raise ValidationError(f"mint_sa_key capabilities target only {IAM_HOST} with POST")
        if not all(p.startswith("/v1/projects/") for p in prefixes):
            raise ValidationError("mint_sa_key path prefixes must be under /v1/projects/")


def enforce_policy(mint: dict, master: bool, scopes: list[str], grant_scopes: list[str]) -> None:
    """Fail closed. Called at define, request-approve and invoke time."""
    mode = mint["mode"]
    if master and mode == "none":
        raise PermissionDenied("the master credential is never used for a raw call; the capability must declare a mint mode")
    if not master and mode != "none":
        raise PermissionDenied("mint modes need a backing item with role master")
    if mode == "downscope":
        if any(is_broad_scope(s) for s in scopes):
            raise PermissionDenied("downscope refuses cloud-platform")
        extra = sorted(set(scopes) - set(grant_scopes))
        if extra:
            raise ValidationError("capability scopes must be a subset of the stored grant's scopes; not granted: " + ", ".join(extra))
    elif mode in IMPERSONATING_MODES and CLOUD_PLATFORM not in grant_scopes:
        raise ValidationError("impersonation needs the master grant to include cloud-platform")


# ---------- request validation ----------

def _split(path: str) -> tuple[str, dict[str, list[str]]]:
    parts = urllib.parse.urlsplit(path)
    return urllib.parse.unquote(parts.path), urllib.parse.parse_qs(parts.query, keep_blank_values=True)


def validate_api_key_body(body: str | None) -> tuple[str, list[str]]:
    """An API key may only be minted with apiTargets; returns (displayName, targets)."""
    try:
        parsed = json.loads(body) if body else None
    except json.JSONDecodeError:
        parsed = None
    if not isinstance(parsed, dict):
        raise ValidationError("minting an API key needs a JSON body with restrictions.apiTargets")
    restrictions = parsed.get("restrictions")
    targets = []
    for t in (restrictions.get("apiTargets") if isinstance(restrictions, dict) else None) or []:
        service = t.get("service") if isinstance(t, dict) else None
        if isinstance(service, str) and service.endswith(".googleapis.com"):
            targets.append(service)
    if not targets:
        raise ValidationError("refusing to mint an unrestricted API key: restrictions.apiTargets is required")
    return str(parsed.get("displayName") or "(no display name)"), sorted(set(targets))


def validate_mint_request(mint: dict, host: str, method: str, path: str, body: str | None) -> None:
    mode = mint["mode"]
    decoded, _ = _split(path)
    if mode == "mint_api_key":
        if method == "POST" and _API_KEYS_CREATE.fullmatch(decoded):
            validate_api_key_body(body)
        elif not (method == "GET" and (_API_KEYS_STRING.fullmatch(decoded) or _OPERATION_PATH.fullmatch(decoded))):
            raise PermissionDenied("mint_api_key allows only create, read key string and poll operation")
    elif mode == "mint_sa_key":
        m = _SA_KEYS_CREATE.fullmatch(decoded)
        if method != "POST" or not m:
            raise PermissionDenied("mint_sa_key allows only keys.create")
        try:
            parsed = json.loads(body) if body else {}
        except json.JSONDecodeError:
            parsed = None
        if not isinstance(parsed, dict):
            raise ValidationError("service-account key request body must be a JSON object")
    elif mode in ("downscope", "impersonate"):
        if host in MASTER_TOKEN_HOSTS:
            raise PermissionDenied("minted children are never sent to the token or iamcredentials hosts")


# ---------- minting ----------

def impersonation_url(sa: str) -> str:
    return f"https://{IAMCRED_HOST}/v1/projects/-/serviceAccounts/{urllib.parse.quote(sa, safe='@')}:generateAccessToken"


def assert_master_host(url: str) -> None:
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    if host not in MASTER_TOKEN_HOSTS:
        raise PermissionDenied("the master token may only be sent to the OAuth and iamcredentials endpoints")


def child_lifetime(lease_left: int) -> int:
    """Seconds a minted child token may live: never past the lease, never past 60s."""
    return max(1, min(MAX_CHILD_LIFETIME, int(lease_left)))


def impersonation_body(scopes: list[str], lifetime: int) -> str:
    return json.dumps({"scope": list(scopes), "lifetime": f"{int(lifetime)}s"}, separators=(",", ":"))


def parse_impersonation_response(status: int, raw: bytes, lifetime: int) -> tuple[str, int]:
    """Return (access_token, seconds). Errors never include response text."""
    if status != 200:
        raise PermissionDenied(f"Google impersonation failed with HTTP {status}")
    if len(raw) > google_sa.MAX_TOKEN_RESPONSE:
        raise ValidationError("Google impersonation response too large")
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        raise ValidationError("Google impersonation response is not JSON") from None
    token = data.get("accessToken") if isinstance(data, dict) else None
    if not isinstance(token, str) or not token or any(c in token for c in "\r\n"):
        raise ValidationError("Google impersonation response did not include an accessToken")
    return token, int(lifetime)


# ---------- artifacts (long-lived things passd must delete) ----------

def find_artifacts(mode: str, method: str, path: str, decoded: Any) -> list[tuple[str, str, str | None]]:
    """Resources a response created or revealed: [(kind, resource, inherit_from)]."""
    found: list[tuple[str, str, str | None]] = []
    p, _ = _split(path)
    op = _OPERATION_PATH.fullmatch(p) if mode == "mint_api_key" else None
    inherit = f"operations/{op.group(1)}" if op else None
    ks = _API_KEYS_STRING.fullmatch(p) if mode == "mint_api_key" else None
    if ks:
        found.append(("api_key", p[len("/v2/"):-len("/keyString")], None))

    def walk(value: Any, top: bool) -> None:
        if isinstance(value, dict):
            name = value.get("name")
            if isinstance(name, str):
                if mode == "mint_api_key" and API_KEY_NAME.fullmatch(name):
                    found.append(("api_key", name, inherit))
                elif mode == "mint_sa_key" and SA_KEY_NAME.fullmatch(name):
                    found.append(("sa_key", name, None))
                elif mode == "mint_api_key" and top and method == "POST" and OPERATION_NAME.fullmatch(name):
                    found.append(("operation", name, None))
            for v in value.values():
                walk(v, False)
        elif isinstance(value, list):
            for v in value:
                walk(v, False)

    walk(decoded, True)
    seen, out = set(), []
    for item in found:
        if item[:2] not in seen:
            seen.add(item[:2])
            out.append(item)
    return out


def delete_target(kind: str, resource: str) -> tuple[str, str, str]:
    """(method, host, path) that deletes or resolves an artifact. Never a secret."""
    if kind == "api_key":
        return "DELETE", APIKEYS_HOST, "/v2/" + resource
    if kind == "sa_key":
        return "DELETE", IAM_HOST, "/v1/" + resource
    if kind == "operation":
        return "GET", APIKEYS_HOST, "/v2/" + resource
    raise ValidationError("unknown artifact kind")


def key_id_of(resource: str) -> str:
    return resource.rsplit("/", 1)[-1]


# ---------- human-readable approval digest ----------

def fmt_duration(seconds: int) -> str:
    seconds = int(seconds)
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds >= size and seconds % size == 0:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"


def _short(scope: str) -> str:
    return scope.rsplit("/", 1)[-1]


def mint_descriptor(mint: dict, scopes: list[str], ttl: int) -> dict:
    """The mint facts bound into the ad1_ digest (no secrets)."""
    out: dict[str, Any] = {"mode": mint["mode"], "scopes": list(scopes)}
    if mint.get("target_service_account"):
        out["target_service_account"] = mint["target_service_account"]
    if mint["mode"] in IMPERSONATING_MODES:
        out["max_token_lifetime_seconds"] = child_lifetime(ttl)
        out["broad"] = any(is_broad_scope(s) for s in scopes)
    if mint.get("key_ttl_seconds"):
        out["key_ttl_seconds"] = mint["key_ttl_seconds"]
    return out


def summarize_mint(mint: dict, host: str, method: str, path: str, body: str | None, scopes: list[str], ttl: int, inner: str) -> str:
    """One-line description of a minting call. ``inner`` is the plain description
    of the downstream API request (from google_user.summarize_user_request)."""
    mode = mint["mode"]
    decoded, _ = _split(path)
    short = ", ".join(_short(s) for s in scopes)
    if mode == "downscope":
        return f"downscope master to {short} → {inner}"
    sa = mint["target_service_account"]
    sa_short = sa[: -len(".iam.gserviceaccount.com")]
    broad = any(is_broad_scope(s) for s in scopes)
    if mode == "impersonate":
        scope_text = ("BROAD " if broad else "") + short
        text = f"mint {fmt_duration(child_lifetime(ttl))} token for sa {sa_short} (scope {scope_text}) → {method} {host}{path}"
        danger = [_short(s) for s in scopes if not _read_only(s)]
        if danger or method != "GET":
            why = ("scopes " + ", ".join(sorted(danger))) if danger else f"{method} request"
            return f"DANGEROUS ({why}): {text}"
        return text
    key_ttl = fmt_duration(mint["key_ttl_seconds"])
    via = f"via sa {sa_short} (scope {'BROAD ' if broad else ''}{short})"
    if mode == "mint_api_key":
        if method == "POST":
            name, targets = validate_api_key_body(body)
            return f"mint API key {name!r} restricted to {', '.join(targets)}, auto-delete in {key_ttl} {via}"
        if _API_KEYS_STRING.fullmatch(decoded):
            return f"read key string of minted API key {decoded.rsplit('/', 2)[-2]} (stored into passd custody, auto-delete in {key_ttl}) {via}"
        return f"poll API-key operation {decoded.rsplit('/', 1)[-1]} {via}"
    m = _SA_KEYS_CREATE.fullmatch(decoded)
    return f"DANGEROUS (private key material): mint a NEW SA PRIVATE KEY for sa {m.group(1) if m else sa}, auto-delete in {key_ttl} (stored into passd custody) {via}"


def _read_only(scope: str) -> bool:
    return scope.endswith(".readonly") or scope in (
        google_sa.GOOGLE_SCOPE_PREFIX + "userinfo.email", google_sa.GOOGLE_SCOPE_PREFIX + "userinfo.profile")
