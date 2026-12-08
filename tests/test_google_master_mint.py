"""Keyless Google master: mint scoped children on demand. No network, fake opener."""
from __future__ import annotations

import io
import json
import logging
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
from email.message import Message
from pathlib import Path
from unittest import mock

from passd import google_master, google_sa
from passd.cli import build_parser
from passd.config import Config
from passd.errors import PermissionDenied, ValidationError
from passd.service import PassdService
try:
    from test_google_service_account import FakeResponse, public_dns
except ImportError:  # run as a package
    from tests.test_google_service_account import FakeResponse, public_dns

PASSWORD = "correct horse battery staple"
CLIENT_ID = "123456789012-abcdefghijklmnopqrstuv0123456789.apps.googleusercontent.com"
CLIENT_SECRET = "GOCSPX-fake-client-secret-0123456789"
REFRESH = "1//0gFAKE-master-refresh-token-0123456789abcdef"
G = "https://www.googleapis.com/auth/"
CLOUD = G + "cloud-platform"
READONLY = G + "gmail.readonly"
YT = G + "youtube.readonly"
SEND = G + "gmail.send"
MESSAGES = "/gmail/v1/users/me/messages"
SEARCH = MESSAGES + "?q=from%3Avet.example.com&format=metadata"
SA = "yt-reader@proj-example-1.iam.gserviceaccount.com"
MINTER = "minter@proj-example-1.iam.gserviceaccount.com"
KEYS = "/v2/projects/proj-example-1/locations/global/keys"
KEY_NAME = "projects/123456/locations/global/keys/key-uid-1"
KEY_STRING = "AIzaSyFAKE-minted-api-key-string-0123456789"
SA_KEYS = "/v1/projects/proj-example-1/serviceAccounts/" + SA + "/keys"
SA_KEY_NAME = f"projects/proj-example-1/serviceAccounts/{SA}/keys/sakey0001"
SA_PRIVATE = "FAKE-base64-private-key-data-0123456789"
YT_PATH = "/youtube/v3/search?q=cats&part=snippet"
API_BODY = json.dumps({"displayName": "youtube-data", "restrictions": {"apiTargets": [{"service": "youtube.googleapis.com"}]}})


def client_json():
    return {"installed": {
        "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET,
        "auth_uri": "https://accounts.google.com/o/oauth2/auth", "token_uri": google_sa.GOOGLE_TOKEN_URI,
        "redirect_uris": ["http://localhost"], "project_id": "proj-example-1",
    }}


class FakeGoogle:
    """oauth2 + iamcredentials + the downstream APIs; records host/auth/body of every call."""

    def __init__(self):
        self.calls: list[dict] = []
        self.issued: list[str] = []      # every token handed out, for leak checks
        self.master_tokens: list[str] = []
        self.child_tokens: list[str] = []
        self.deleted: list[str] = []
        self.delete_status = 204
        self.op_done = True
        self.lock = threading.Lock()

    def open(self, req, timeout=None):
        url = req.full_url
        parsed = urllib.parse.urlsplit(url)
        method = req.get_method()
        body = req.data.decode() if req.data else None
        auth = req.get_header("Authorization")
        with self.lock:
            self.calls.append({"host": parsed.hostname, "path": parsed.path, "query": parsed.query, "method": method, "auth": auth, "body": body})
            n = len(self.calls)
        if url == google_sa.GOOGLE_TOKEN_URI:
            form = {k: v[0] for k, v in urllib.parse.parse_qs(body).items()}
            assert form["grant_type"] == "refresh_token" and form["refresh_token"] == REFRESH, form
            token = f"ya29.FAKE-MASTER-{n}-" + "m" * 40
            self.issued.append(token)
            self.master_tokens.append(token)
            return FakeResponse(200, json.dumps({"access_token": token, "expires_in": 3599, "token_type": "Bearer", "scope": form["scope"]}).encode())
        if parsed.hostname == google_master.IAMCRED_HOST:
            assert auth and auth.removeprefix("Bearer ") in self.master_tokens
            token = f"ya29.FAKE-CHILD-{n}-" + "c" * 40
            self.issued.append(token)
            self.child_tokens.append(token)
            return FakeResponse(200, json.dumps({"accessToken": token, "expireTime": "2099-01-01T00:00:00Z"}).encode())
        if method == "DELETE":
            if self.delete_status >= 400:
                raise urllib.error.HTTPError(url, self.delete_status, "err", Message(), io.BytesIO(b"{}"))
            self.deleted.append(parsed.path)
            return FakeResponse(200, b"{}")
        if parsed.hostname == google_master.APIKEYS_HOST:
            if method == "POST":
                return FakeResponse(200, json.dumps({"name": "operations/op-1", "done": False}).encode())
            if parsed.path == "/v2/operations/op-1":
                resp = {"name": "operations/op-1", "done": self.op_done}
                if self.op_done:
                    resp["response"] = {"name": KEY_NAME, "uid": "key-uid-1", "displayName": "youtube-data"}
                return FakeResponse(200, json.dumps(resp).encode())
            if parsed.path.endswith("/keyString"):
                return FakeResponse(200, json.dumps({"keyString": KEY_STRING}).encode())
        if parsed.hostname == google_master.IAM_HOST and method == "POST":
            return FakeResponse(200, json.dumps({"name": SA_KEY_NAME, "privateKeyData": SA_PRIVATE, "keyType": "USER_MANAGED"}).encode())
        return FakeResponse(200, json.dumps({"items": [], "echo_auth": auth, "messages": [{"id": "m1"}]}).encode())

    def hosts_with(self, token):
        return {c["host"] for c in self.calls if c["auth"] == "Bearer " + token}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = Config.initialize(Path(self.tmp.name), PASSWORD)
        self.service = PassdService(self.cfg, self.cfg.derive_and_verify(PASSWORD))
        self.fake = FakeGoogle()
        self.service._http_opener = self.fake
        self.dns = mock.patch("passd.service.socket.getaddrinfo", side_effect=public_dns)
        self.dns.start()
        self.service.create_vault("Google")
        self.master = self.service.import_google_user(
            "Google", "master", json.dumps(client_json()), REFRESH,
            [CLOUD, READONLY, G + "userinfo.email"], role="master",
        )
        self.plain = self.service.import_google_user("Google", "plain-gmail", json.dumps(client_json()), REFRESH, [READONLY])
        agent = self.service.create_agent("hermes", scopes=["capability.request", "capability.invoke"], vault_refs=[], item_refs=[], allowed_hosts=[], ttl_seconds=3600)
        self.token = agent["token"]
        self.agent_row = self.service.authenticate_agent(self.token)

    def tearDown(self):
        self.dns.stop()
        self.service.close()
        self.tmp.cleanup()

    def put(self, cap_id="cap", **kw):
        d = {"id": cap_id, "kind": "google_user_oauth", "description": "x", "backing_uri": self.master["backing_uri"],
             "scopes": [READONLY], "hosts": ["gmail.googleapis.com"], "methods": ["GET"],
             "path_prefixes": [MESSAGES], "timeout_seconds": 5, "mint": "downscope"}
        d.update(kw)
        return self.service.put_capability(d)

    def put_impersonate(self, cap_id="yt", **kw):
        d = dict(scopes=[YT], hosts=["youtube.googleapis.com"], path_prefixes=["/youtube/v3/"], mint="impersonate", target_service_account=SA)
        d.update(kw)
        return self.put(cap_id, **d)

    def put_api_key(self, cap_id="apikey", **kw):
        d = dict(scopes=[CLOUD], hosts=["apikeys.googleapis.com"], methods=["GET", "POST"], path_prefixes=["/v2/projects/", "/v2/operations/"],
                 mint="mint_api_key", target_service_account=MINTER, allow_broad_scope=True, key_ttl_seconds=7 * 86400)
        d.update(kw)
        return self.put(cap_id, **d)

    def request(self, cap, *, path, method="GET", body=None, ttl=300, uses=1):
        return self.service.request_capability(self.agent_row, capability_id=cap, method=method, path=path, reason="why", ttl_seconds=ttl, max_uses=uses, host=None, body=body)

    def approve(self, req):
        return self.service.approve_access(req["id"], ttl_seconds=None, max_uses=None)

    def invoke(self, cap, *, path, method="GET", body=None):
        return self.service.invoke_capability(cap, method=method, path=path, body=body, agent_token=self.token, reason="approved")

    def run_cap(self, cap, **kw):
        self.approve(self.request(cap, **{k: v for k, v in kw.items() if k in ("path", "method", "body", "ttl", "uses")}))
        return self.invoke(cap, **{k: v for k, v in kw.items() if k in ("path", "method", "body")})

    def audit_text(self):
        return json.dumps(self.service.list_audit(limit=1000))


class MasterPolicyTest(Base):
    def test_master_raw_use_refused(self):
        with self.assertRaises(PermissionDenied):
            self.put("raw", mint="none")
        # even a plain capability cannot be pointed at the master without a mint mode
        d = {"id": "raw2", "kind": "google_user_oauth", "description": "x", "backing_uri": self.master["backing_uri"],
             "scopes": [READONLY], "hosts": ["gmail.googleapis.com"], "methods": ["GET"], "path_prefixes": [MESSAGES]}
        with self.assertRaises(PermissionDenied):
            self.service.put_capability(d)
        self.assertEqual(self.fake.calls, [])

    def test_master_never_granted_through_secret_leases(self):
        agent = self.service.create_agent("raw", scopes=["access.request", "secret.use"], vault_refs=[], item_refs=[], allowed_hosts=[], ttl_seconds=3600)
        row = self.service.authenticate_agent(agent["token"])
        with self.assertRaises((PermissionDenied, ValidationError)):
            req = self.service.request_access(
                row, uri="pass://Google/master/google_user_grant", capability="secret.use",
                target_host="oauth2.googleapis.com", reason="try", ttl_seconds=300, max_uses=1,
            )
            self.service.approve_access(req["id"], ttl_seconds=None, max_uses=None)
        self.assertEqual(self.fake.calls, [])

    def test_mint_modes_need_a_master_backing(self):
        with self.assertRaises(PermissionDenied):
            self.put("p", backing_uri=self.plain["backing_uri"], mint="downscope")
        with self.assertRaises(ValidationError):
            self.put("bad", mint="teleport")

    def test_master_role_listed_and_secretless(self):
        self.assertEqual(self.master["role"], "master")
        blob = json.dumps(self.master)
        for s in (REFRESH, CLIENT_SECRET):
            self.assertNotIn(s, blob)
        with self.assertRaises(ValidationError):
            self.service.import_google_user("Google", "x", json.dumps(client_json()), REFRESH, [READONLY], role="root")

    def test_mint_only_on_google_user_capabilities(self):
        with self.assertRaises(ValidationError):
            self.service.put_capability({
                "id": "sa-ish", "kind": "http_secret", "description": "x", "backing_uri": "pass://Google/plain-gmail/google_user_grant",
                "hosts": ["example.com"], "methods": ["GET"], "path_prefixes": ["/a"], "mint": "downscope",
            })


class DownscopeTest(Base):
    def test_subset_enforced_and_cloud_platform_refused(self):
        with self.assertRaises(ValidationError):
            self.put(scopes=[SEND])  # not in the master grant
        with self.assertRaises(ValidationError):
            self.put(scopes=[CLOUD], hosts=["compute.googleapis.com"], path_prefixes=["/compute/"])
        with self.assertRaises(ValidationError):
            self.put(target_service_account=SA)
        self.put()

    def test_downscope_refreshes_with_narrow_scope_only(self):
        self.put()
        result = self.run_cap("cap", path=SEARCH)
        self.assertEqual(result["status"], 200)
        token_calls = [c for c in self.fake.calls if c["host"] == "oauth2.googleapis.com"]
        self.assertEqual(len(token_calls), 1)
        self.assertEqual(urllib.parse.parse_qs(token_calls[0]["body"])["scope"], [READONLY])
        api = self.fake.calls[-1]
        self.assertEqual((api["host"], api["path"]), ("gmail.googleapis.com", MESSAGES))
        self.assertEqual(api["auth"], "Bearer " + self.fake.master_tokens[0])
        self.assertNotIn(self.fake.issued[0], json.dumps(result))

    def test_summary(self):
        self.put()
        self.request("cap", path=SEARCH)
        card = self.service.pending_access()[0]
        self.assertEqual(card["summary"], 'downscope master to gmail.readonly → read Gmail: search "from:vet.example.com" (metadata)')
        self.assertEqual(card["mint"]["mode"], "downscope")
        self.assertEqual(card["mint"]["scopes"], [READONLY])


class ImpersonateTest(Base):
    def test_requires_valid_sa_and_broad_flag(self):
        for bad in (None, "", "x@gmail.com", "a@b.iam.gserviceaccount.com.evil.com", "UPPER@x.iam.gserviceaccount.com"):
            with self.assertRaises(ValidationError, msg=bad):
                self.put_impersonate(target_service_account=bad)
        with self.assertRaises(ValidationError):
            self.put_impersonate(scopes=[CLOUD])  # broad without the flag
        self.put_impersonate(scopes=[CLOUD], allow_broad_scope=True)
        with self.assertRaises(ValidationError):
            self.put_impersonate("k", key_ttl_seconds=60)

    def test_impersonation_request_is_exact_and_lifetime_bounded(self):
        self.put_impersonate()
        self.run_cap("yt", path=YT_PATH, ttl=600)
        call = next(c for c in self.fake.calls if c["host"] == google_master.IAMCRED_HOST)
        self.assertEqual(call["method"], "POST")
        self.assertEqual(call["path"], f"/v1/projects/-/serviceAccounts/{SA}:generateAccessToken")
        body = json.loads(call["body"])
        self.assertEqual(body["scope"], [YT])
        self.assertEqual(body["lifetime"], "60s")  # one approved call: the child token lives a minute, never 1h
        # the approval window itself is capped, so a long ask can never mint longer
        self.put_impersonate("yt2")
        self.run_cap("yt2", path=YT_PATH, ttl=3000)
        long_call = [c for c in self.fake.calls if c["host"] == google_master.IAMCRED_HOST][-1]
        self.assertEqual(json.loads(long_call["body"])["lifetime"], "60s")

    def test_master_token_only_reaches_oauth_and_iamcredentials(self):
        self.put_impersonate()
        self.run_cap("yt", path=YT_PATH)
        master_token = self.fake.master_tokens[0]
        self.assertEqual(self.fake.hosts_with(master_token), {google_master.IAMCRED_HOST})
        for t in self.fake.child_tokens:
            self.assertEqual(self.fake.hosts_with(t), {"youtube.googleapis.com"})
        oauth = [c for c in self.fake.calls if c["host"] == "oauth2.googleapis.com"]
        self.assertEqual(urllib.parse.parse_qs(oauth[0]["body"])["scope"], [CLOUD])

    def test_child_used_only_on_declared_host_path(self):
        self.put_impersonate()
        self.approve(self.request("yt", path=YT_PATH))
        with self.assertRaises(PermissionDenied):
            self.invoke("yt", path="/youtube/v3/channels?mine=true")
        self.assertEqual([c for c in self.fake.calls if c["host"] == "youtube.googleapis.com"], [])
        with self.assertRaises(PermissionDenied):
            self.request("yt", path="/drive/v3/files")
        self.invoke("yt", path=YT_PATH)
        yt = [c for c in self.fake.calls if c["host"] == "youtube.googleapis.com"]
        self.assertEqual(len(yt), 1)
        self.assertEqual(yt[0]["auth"], "Bearer " + self.fake.child_tokens[0])

    def test_iamcredentials_is_not_a_target(self):
        with self.assertRaises(ValidationError):
            self.put_impersonate(hosts=["iamcredentials.googleapis.com"], path_prefixes=["/v1/"])

    def test_summary_and_broad_marking(self):
        self.put_impersonate()
        self.request("yt", path=YT_PATH, ttl=3000)
        card = self.service.pending_access()[0]
        self.assertEqual(card["summary"], "mint 1m token for sa yt-reader@proj-example-1 (scope youtube.readonly) → GET youtube.googleapis.com" + YT_PATH)
        self.assertEqual(card["mint"]["target_service_account"], SA)
        self.service.deny_access(card["id"])
        self.put_impersonate("big", scopes=[CLOUD], allow_broad_scope=True, hosts=["compute.googleapis.com"], path_prefixes=["/compute/"])
        self.request("big", path="/compute/v1/projects/p/zones")
        card = self.service.pending_access()[0]
        self.assertIn("BROAD", card["summary"])
        self.assertTrue(card["mint"]["broad"])

    def test_mint_is_bound_into_the_digest(self):
        self.put_impersonate()
        a = self.request("yt", path=YT_PATH, ttl=300)
        b = self.request("yt", path=YT_PATH, ttl=900)
        self.assertNotEqual(a["authority_digest"], b["authority_digest"])

    def test_cache_and_eviction(self):
        self.put_impersonate()
        for uses in (2, 3, 100):
            with self.assertRaises(ValidationError):
                self.request("yt", path=YT_PATH, uses=uses)  # Google access is one approval = one use
        self.approve(self.request("yt", path=YT_PATH))
        self.invoke("yt", path=YT_PATH)
        self.assertEqual(len(self.fake.child_tokens), 1)
        with self.assertRaises(PermissionDenied):
            self.invoke("yt", path=YT_PATH)  # spent
        self.assertEqual(len(self.fake.child_tokens), 1)
        # the next call needs its own approval and a freshly minted child
        self.approve(self.request("yt", path=YT_PATH))
        self.invoke("yt", path=YT_PATH)
        self.assertEqual(len(self.fake.child_tokens), 2)
        self.assertNotEqual(self.fake.child_tokens[0], self.fake.child_tokens[1])
        # revoking an approved-but-unused request leaves nothing minted
        req = self.request("yt", path=YT_PATH)
        self.approve(req)
        self.service.revoke_access(req["id"])
        with self.assertRaises(PermissionDenied):
            self.invoke("yt", path=YT_PATH)
        self.assertEqual(len(self.fake.child_tokens), 2)

    def test_denied_impersonation_is_a_clean_error(self):
        self.put_impersonate()
        real_open = self.fake.open

        def deny(req, timeout=None):
            if urllib.parse.urlsplit(req.full_url).hostname == google_master.IAMCRED_HOST:
                raise urllib.error.HTTPError(req.full_url, 403, "no", Message(), io.BytesIO(b'{"error":"echo ' + REFRESH.encode() + b'"}'))
            return real_open(req, timeout)

        self.service._http_opener = mock.Mock(open=deny)
        self.approve(self.request("yt", path=YT_PATH))
        with self.assertRaises(PermissionDenied) as cm:
            self.invoke("yt", path=YT_PATH)
        self.assertNotIn(REFRESH, str(cm.exception))
        self.assertIn("403", str(cm.exception))


class ApiKeyMintTest(Base):
    def test_definition_rules(self):
        for bad in ({"key_ttl_seconds": None}, {"key_ttl_seconds": 5}, {"key_ttl_seconds": 40 * 86400}, {"allow_broad_scope": False}, {"hosts": ["compute.googleapis.com"]}, {"allow_sa_key": True}):
            with self.assertRaises(ValidationError, msg=bad):
                self.put_api_key("bad", **bad)
        self.put_api_key()

    def test_unrestricted_key_refused_at_request_time(self):
        self.put_api_key()
        for body in (None, "{}", json.dumps({"displayName": "x"}), json.dumps({"restrictions": {"apiTargets": []}}), json.dumps({"restrictions": {"apiTargets": [{"service": "evil.example"}]}}), "not json"):
            with self.assertRaises(ValidationError, msg=body):
                self.request("apikey", path=KEYS, method="POST", body=body)
        with self.assertRaises(PermissionDenied):
            self.request("apikey", path="/v2/projects/p/locations/global/keys/k", method="PATCH")
        self.assertEqual(self.fake.calls, [])

    def test_summary(self):
        self.put_api_key()
        self.request("apikey", path=KEYS, method="POST", body=API_BODY)
        card = self.service.pending_access()[0]
        self.assertEqual(card["summary"], "mint API key 'youtube-data' restricted to youtube.googleapis.com, auto-delete in 7d via sa minter@proj-example-1 (scope BROAD cloud-platform)")
        self.assertEqual(card["mint"]["key_ttl_seconds"], 7 * 86400)

    def mint_and_read(self):
        self.put_api_key()
        self.run_cap("apikey", path=KEYS, method="POST", body=API_BODY)
        res = self.run_cap("apikey", path="/v2/operations/op-1")
        res2 = self.run_cap("apikey", path=f"/v2/{KEY_NAME}/keyString")
        return res, res2

    def test_key_string_goes_to_custody_never_to_the_agent(self):
        res, res2 = self.mint_and_read()
        self.assertNotIn(KEY_STRING, json.dumps(res2))
        self.assertIn("passd-redacted:pass://", res2["body"])
        self.assertEqual(len(res2["custody_refs"]), 1)
        self.assertEqual(res2["minted_artifacts"][0]["key_id"], "key-uid-1")
        item = self.service.resolve_item_ref(res2["custody_refs"][0])
        self.assertEqual(self.service._extract_field(self.service._item_payload(item[0]), item[1]), KEY_STRING)
        self.assertNotIn(KEY_STRING, self.audit_text())
        live = self.service.list_minted()
        self.assertEqual([m["kind"] for m in live].count("api_key"), 1)

    def test_sweep_deletes_expired_keys_and_custody_items_idempotently(self):
        _, res2 = self.mint_and_read()
        ref = res2["custody_refs"][0]
        before = self.service.sweep_minted()
        self.assertEqual(before["deleted"], 0)  # nothing expired yet
        self.assertEqual(self.fake.deleted, [])
        at = int(time.time()) + 8 * 86400
        out = self.service.sweep_minted(at=at)
        self.assertEqual(self.fake.deleted, [f"/v2/{KEY_NAME}"])
        self.assertGreaterEqual(out["deleted"], 1)
        self.assertEqual(out["custody_items_removed"], 1)
        with self.assertRaises(Exception):
            item = self.service.resolve_item_ref(ref)
            self.service._extract_field(self.service._item_payload(item[0]), item[1])
        # idempotent: second sweep does nothing
        n_calls = len(self.fake.calls)
        again = self.service.sweep_minted(at=at)
        self.assertEqual(again["deleted"], 0)
        self.assertEqual(len(self.fake.calls), n_calls)
        self.assertEqual(self.service.list_minted(), [])
        # the sweep used a freshly impersonated minter token on apikeys only
        delete = next(c for c in self.fake.calls if c["method"] == "DELETE")
        self.assertEqual(delete["host"], google_master.APIKEYS_HOST)
        self.assertIn(delete["auth"].removeprefix("Bearer "), self.fake.child_tokens)
        self.assertNotIn(KEY_STRING, self.audit_text())
        ops = {r["operation"] for r in self.service.list_audit(limit=1000)}
        self.assertIn("mint.sweep", ops)

    def test_failed_delete_keeps_record_for_retry(self):
        self.mint_and_read()
        at = int(time.time()) + 8 * 86400
        self.fake.delete_status = 500
        out = self.service.sweep_minted(at=at)
        self.assertGreaterEqual(out["failed"], 1)
        self.assertEqual(len(self.service.list_minted()), 1)
        self.fake.delete_status = 204
        out = self.service.sweep_minted(at=at)
        self.assertEqual(out["deleted"], 1)
        self.assertEqual(self.service.list_minted(), [])

    def test_unpolled_operation_is_still_swept(self):
        self.put_api_key()
        self.run_cap("apikey", path=KEYS, method="POST", body=API_BODY)
        self.assertEqual([m["kind"] for m in self.service.list_minted()], ["operation"])
        out = self.service.sweep_minted(at=int(time.time()) + 8 * 86400)
        self.assertEqual(self.fake.deleted, [f"/v2/{KEY_NAME}"])
        self.assertEqual(self.service.list_minted(), [])
        self.assertGreaterEqual(out["deleted"], 1)

    def test_audit_records_mint_facts_without_values(self):
        self.mint_and_read()
        text = self.audit_text()
        details = [json.dumps(r.get("detail")) for r in self.service.list_audit(limit=1000) if r["operation"] == "capability.mint"]
        self.assertTrue(details)
        self.assertIn('"mode": "mint_api_key"', details[0].replace('":"', '": "'))
        self.assertIn(MINTER, details[0])
        self.assertIn(CLOUD, details[0])
        for secret in self.fake.issued + [KEY_STRING, REFRESH, CLIENT_SECRET]:
            self.assertNotIn(secret, text)
        self.assertIn("key-uid-1", text)  # key id + expiry recorded


class SaKeyMintTest(Base):
    def put_sa_key(self, cap_id="sakey", **kw):
        d = dict(scopes=[CLOUD], allow_broad_scope=True, hosts=["iam.googleapis.com"], methods=["POST"], path_prefixes=["/v1/projects/"],
                 mint="mint_sa_key", target_service_account=MINTER, allow_sa_key=True, key_ttl_seconds=3600)
        d.update(kw)
        return self.put(cap_id, **d)

    def test_needs_flag_and_ttl(self):
        with self.assertRaises(ValidationError):
            self.put_sa_key(allow_sa_key=False)
        with self.assertRaises(ValidationError):
            self.put_sa_key(key_ttl_seconds=None)
        with self.assertRaises(ValidationError):
            self.put_sa_key(methods=["GET"])
        self.put_sa_key()

    def test_mint_then_sweep(self):
        self.put_sa_key()
        self.request("sakey", path=SA_KEYS, method="POST", body="{}")
        card = self.service.pending_access()[0]
        self.assertTrue(card["summary"].startswith("DANGEROUS (private key material)"), card["summary"])
        self.service.deny_access(card["id"])
        res = self.run_cap("sakey", path=SA_KEYS, method="POST", body="{}")
        self.assertNotIn(SA_PRIVATE, json.dumps(res))
        self.assertEqual(len(res["custody_refs"]), 1)
        self.assertNotIn(SA_PRIVATE, self.audit_text())
        out = self.service.sweep_minted(at=int(time.time()) + 7200)
        self.assertEqual(out["deleted"], 1)
        self.assertEqual(self.fake.deleted, [f"/v1/{SA_KEY_NAME}"])
        self.assertEqual(out["custody_items_removed"], 1)


class HygieneTest(Base):
    def test_no_token_or_secret_on_disk_logs_or_listings(self):
        self.put_impersonate()
        self.put()
        with self.assertLogs(level="DEBUG") as logs:
            logging.getLogger("passd").debug("probe")
            self.run_cap("yt", path=YT_PATH)
            self.run_cap("cap", path=SEARCH)
        blob = "\n".join(logs.output) + json.dumps(self.service.list_capabilities()) + json.dumps(self.service.pending_access()) + self.audit_text()
        for s in self.fake.issued + [REFRESH, CLIENT_SECRET]:
            self.assertNotIn(s, blob)
        self.service.close()
        for path in Path(self.tmp.name).rglob("*"):
            if path.is_file():
                data = path.read_bytes().decode("latin-1")
                for s in self.fake.issued + [REFRESH, CLIENT_SECRET]:
                    self.assertNotIn(s, data)
        self.service = PassdService(self.cfg, self.cfg.derive_and_verify(PASSWORD))

    def test_catalog_shows_mint_mode_not_backing(self):
        self.put_impersonate()
        blob = json.dumps(self.service.list_capabilities())
        self.assertNotIn("pass://", blob)

    def test_definition_change_invalidates_approval(self):
        self.put_impersonate()
        self.approve(self.request("yt", path=YT_PATH))
        self.put_impersonate(target_service_account="other-sa@proj-example-1.iam.gserviceaccount.com")
        with self.assertRaises(PermissionDenied):
            self.invoke("yt", path=YT_PATH)
        self.assertEqual([c for c in self.fake.calls if c["host"] == google_master.IAMCRED_HOST], [])


class CliTest(unittest.TestCase):
    def test_cli_surface(self):
        p = build_parser()
        a = p.parse_args(["capability", "put-google-user", "c", "--backing-uri", "pass://V/I/google_user_grant", "--mint", "mint_api_key", "--target-service-account", MINTER, "--allow-broad-scope", "--key-ttl", "7d", "--scope", CLOUD])
        self.assertEqual((a.mint, a.allow_broad_scope, a.key_ttl), ("mint_api_key", True, "7d"))
        self.assertEqual(p.parse_args(["item", "google-user-login", "--vault", "V", "--title", "t", "--scopes", "a", "--role", "master"]).role, "master")
        self.assertEqual(p.parse_args(["mint", "sweep"]).mint_command, "sweep")
        with self.assertRaises(SystemExit):
            p.parse_args(["item", "google-user-login", "--vault", "V", "--title", "t", "--scopes", "a", "--role", "root"])


class PolicyUnitTest(unittest.TestCase):
    def test_helpers(self):
        self.assertEqual(google_master.child_lifetime(10 ** 6), 60)
        self.assertEqual(google_master.child_lifetime(45), 45)
        self.assertEqual(google_master.fmt_duration(3600), "1h")
        with self.assertRaises(PermissionDenied):
            google_master.assert_master_host("https://gmail.googleapis.com/x")
        google_master.assert_master_host("https://iamcredentials.googleapis.com/x")
        google_master.assert_master_host(google_sa.GOOGLE_TOKEN_URI)


if __name__ == "__main__":
    unittest.main()
