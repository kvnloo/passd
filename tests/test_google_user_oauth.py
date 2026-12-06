"""google_user_oauth capability kind: no network, fake token endpoint + fake Gmail."""
from __future__ import annotations

import io
import json
import logging
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from email.message import Message
from pathlib import Path
from unittest import mock

from passd import google_sa, google_user
from passd.cli import build_parser, read_google_user_stdin
from passd.client import PassdClient, RpcError
from passd.config import Config
from passd.errors import Conflict, PermissionDenied, ValidationError
from passd.server import PassdUnixServer
from passd.service import PassdService
try:
    from test_google_service_account import FakeResponse, public_dns
except ImportError:  # run as a package
    from tests.test_google_service_account import FakeResponse, public_dns

MASTER = "correct horse battery staple"
CLIENT_ID = "123456789012-abcdefghijklmnopqrstuv0123456789.apps.googleusercontent.com"
CLIENT_SECRET = "GOCSPX-FAKE-client-secret-0123456789"
REFRESH = "1//0gFAKE-refresh-token-0123456789abcdefABCDEF"
READONLY = "https://www.googleapis.com/auth/gmail.readonly"
SEND = "https://www.googleapis.com/auth/gmail.send"
CAL = "https://www.googleapis.com/auth/calendar.readonly"
MESSAGES = "/gmail/v1/users/me/messages"
SEARCH = MESSAGES + "?q=from%3Avet.example.com&format=metadata"


def client_json(**inst) -> dict:
    installed = {
        "client_id": CLIENT_ID,
        "project_id": "fake-project",
        "auth_uri": "https://accounts.google.com/o/oauth2/auth",
        "token_uri": "https://oauth2.googleapis.com/token",
        "client_secret": CLIENT_SECRET,
        "redirect_uris": ["http://localhost"],
    }
    installed.update(inst)
    return {"installed": installed}


class FakeGoogleUser:
    """Fake oauth2 token endpoint + Gmail. Records every request."""

    def __init__(self):
        self.token_calls: list[dict] = []
        self.api_calls: list[dict] = []
        self.issued: list[str] = []
        self.token_status = 200
        self.api_responses: dict[str, tuple[int, object]] = {}
        self.lock = threading.Lock()

    def open(self, req, timeout=None):
        url = req.full_url
        if url == google_sa.GOOGLE_TOKEN_URI:
            form = {k: v[0] for k, v in urllib.parse.parse_qs(req.data.decode()).items()}
            with self.lock:
                self.token_calls.append(form)
                n = len(self.token_calls)
            if form["grant_type"] == "authorization_code":
                assert form["code"] == "FAKE-AUTH-CODE" and form.get("code_verifier"), form
                return FakeResponse(200, json.dumps({
                    "access_token": "ya29.LOGIN-ACCESS", "refresh_token": REFRESH, "expires_in": 3599,
                    "token_type": "Bearer", "scope": READONLY + " openid",
                    "id_token": "eyJ.FAKE.IDTOKEN",
                }).encode())
            assert form["grant_type"] == "refresh_token", form
            assert form["refresh_token"] == REFRESH and form["client_id"] == CLIENT_ID and form["client_secret"] == CLIENT_SECRET, form
            if self.token_status != 200:
                body = json.dumps({"error": "invalid_grant", "error_description": "echo " + REFRESH}).encode()
                raise urllib.error.HTTPError(url, self.token_status, "bad", Message(), io.BytesIO(body))
            token = f"ya29.FAKE-USER-ACCESS-{n}-" + "x" * 40
            self.issued.append(token)
            return FakeResponse(200, json.dumps({"access_token": token, "expires_in": 3599, "token_type": "Bearer", "scope": form["scope"]}).encode())
        parsed = urllib.parse.urlsplit(url)
        with self.lock:
            self.api_calls.append({
                "host": parsed.hostname, "path": parsed.path, "query": parsed.query, "method": req.get_method(),
                "auth": req.get_header("Authorization"), "body": req.data.decode() if req.data else None,
            })
        status, body = self.api_responses.get(parsed.path, (200, {"messages": [{"id": "m1", "threadId": "t1"}], "echo_auth": req.get_header("Authorization")}))
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        if status >= 400:
            raise urllib.error.HTTPError(url, status, "err", Message(), io.BytesIO(raw))
        return FakeResponse(status, raw)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = Config.initialize(Path(self.tmp.name), MASTER)
        self.service = PassdService(self.cfg, self.cfg.derive_and_verify(MASTER))
        self.fake = FakeGoogleUser()
        self.service._http_opener = self.fake
        self.dns = mock.patch("passd.service.socket.getaddrinfo", side_effect=public_dns)
        self.dns.start()
        self.service.create_vault("Google")
        self.imported = self.service.import_google_user("Google", "kevin-gmail", json.dumps(client_json()), REFRESH, [READONLY, CAL])
        self.agent = self.service.create_agent(
            "hermes-mail", scopes=["capability.request", "capability.invoke"], vault_refs=[], item_refs=[],
            allowed_hosts=[], ttl_seconds=3600,
        )
        self.agent_row = self.service.authenticate_agent(self.agent["token"])
        self.put_cap()

    def tearDown(self):
        self.dns.stop()
        self.service.close()
        self.tmp.cleanup()

    def put_cap(self, **extra):
        definition = {
            "id": "gmail.readonly.search", "kind": "google_user_oauth", "description": "Search Gmail (read-only)",
            "backing_uri": self.imported["backing_uri"], "scopes": [READONLY], "hosts": ["gmail.googleapis.com"],
            "methods": ["GET"], "path_prefixes": [MESSAGES], "timeout_seconds": 5,
        }
        definition.update(extra)
        return self.service.put_capability(definition)

    def request(self, *, path=SEARCH, method="GET", body=None, uses=1, ttl=300, host=None, cap="gmail.readonly.search"):
        return self.service.request_capability(
            self.agent_row, capability_id=cap, method=method, path=path, reason="find the invoice",
            ttl_seconds=ttl, max_uses=uses, host=host, body=body,
        )

    def approve(self, req):
        return self.service.approve_access(req["id"], ttl_seconds=None, max_uses=None)

    def invoke(self, *, path=SEARCH, method="GET", body=None, host=None, cap="gmail.readonly.search"):
        return self.service.invoke_capability(
            cap, method=method, path=path, body=body, agent_token=self.agent["token"], reason="approved read", host=host,
        )


class ImportAndStdinTest(unittest.TestCase):
    def test_client_json_validation(self):
        good = google_user.parse_client_json(json.dumps(client_json()))
        self.assertEqual(good["client_id"], CLIENT_ID)
        bad = [
            "not json", json.dumps([1]), json.dumps({"web": client_json()["installed"]}),
            json.dumps(client_json(client_id="")), json.dumps(client_json(client_secret="")),
            json.dumps({"installed": {k: v for k, v in client_json()["installed"].items() if k != "client_secret"}}),
            json.dumps(client_json(token_uri="https://evil.example/token")),
            json.dumps(client_json(token_uri="http://oauth2.googleapis.com/token")),
            json.dumps(client_json(auth_uri="https://evil.example/auth")),
        ]
        for value in bad:
            with self.assertRaises(ValidationError, msg=value[:50]) as cm:
                google_user.parse_client_json(value)
            self.assertNotIn(CLIENT_SECRET, str(cm.exception))

    def test_stdin_parser_splits_client_and_refresh(self):
        text = json.dumps(client_json(), indent=2) + "\n" + REFRESH + "\n"
        client, token = google_user.parse_import_stdin(text)
        self.assertEqual(token, REFRESH)
        self.assertEqual(client["client_secret"], CLIENT_SECRET)
        for bad in (json.dumps(client_json()), "garbage " + REFRESH, json.dumps(client_json()) + "\nshort", json.dumps(client_json()) + "\nhas space token 123456"):
            with self.assertRaises(ValidationError):
                google_user.parse_import_stdin(bad)

    def test_cli_has_no_argv_secret_options_and_reads_stdin(self):
        parser = build_parser()
        # No secret-bearing flag exists on either command.
        help_text = []
        for argv in (["item", "import-google-user", "-h"], ["item", "google-user-login", "-h"]):
            with self.assertRaises(SystemExit), mock.patch("sys.stdout", new_callable=io.StringIO) as out:
                parser.parse_args(argv)
            help_text.append(out.getvalue())
        for text in help_text:
            for forbidden in ("--refresh-token", "--client-secret", "--client-json", "--key"):
                self.assertNotIn(forbidden, text)
        with self.assertRaises(SystemExit), mock.patch("sys.stderr", new_callable=io.StringIO):
            parser.parse_args(["item", "import-google-user", "--vault", "G", "--title", "t", "--scopes", READONLY, "--refresh-token", REFRESH])
        args = parser.parse_args(["item", "import-google-user", "--vault", "G", "--title", "t", "--scopes", READONLY])
        self.assertEqual(args.scopes, READONLY)
        with mock.patch("sys.stdin", io.StringIO(json.dumps(client_json()) + "\n" + REFRESH + "\n")):
            client, token = read_google_user_stdin()
        self.assertEqual((client["client_id"], token), (CLIENT_ID, REFRESH))
        with self.assertRaises(SystemExit):
            parser.parse_args(["item", "import-google-user", "--vault", "G", "--title", "t"])  # --scopes required

    def test_import_returns_metadata_only_and_stores_encrypted(self):
        tmp = tempfile.TemporaryDirectory()
        cfg = Config.initialize(Path(tmp.name), MASTER)
        service = PassdService(cfg, cfg.derive_and_verify(MASTER))
        try:
            service.create_vault("Google")
            out = service.import_google_user("Google", "kevin-gmail", json.dumps(client_json()), REFRESH, f"{READONLY} {CAL}".split())
            blob = json.dumps(out)
            for secret in (REFRESH, CLIENT_SECRET, "FAKE-refresh"):
                self.assertNotIn(secret, blob)
            self.assertEqual(out["client_id_suffix"], "…" + CLIENT_ID.split(".apps")[0][-6:])
            self.assertEqual(out["scopes"], sorted([READONLY, CAL]))
            self.assertEqual(out["token_uri"], "https://oauth2.googleapis.com/token")
            self.assertTrue(out["backing_uri"].endswith("/google_user_grant"))
            for path in Path(tmp.name).rglob("*"):
                if path.is_file():
                    data = path.read_bytes().decode("latin-1")
                    self.assertNotIn(REFRESH, data)
                    self.assertNotIn(CLIENT_SECRET, data)
            with self.assertRaises(ValidationError):
                service.import_google_user("Google", "x", json.dumps(client_json()), REFRESH, [])
            with self.assertRaises(ValidationError):
                service.import_google_user("Google", "x", json.dumps(client_json()), REFRESH, ["https://evil.example/auth"])
            with self.assertRaises(ValidationError):
                service.import_google_user("Google", "x", json.dumps(client_json()), "short", [READONLY])
            service.put_item("Google", "other", {"password": "***"})
            with self.assertRaises(Conflict):
                service.import_google_user("Google", "other", json.dumps(client_json()), REFRESH, [READONLY])
        finally:
            service.close()
            tmp.cleanup()


class DefinitionTest(Base):
    def test_scopes_must_be_subset_of_stored_grant(self):
        with self.assertRaises(ValidationError) as cm:
            self.put_cap(id="gmail.send", scopes=[SEND])
        self.assertIn("subset", str(cm.exception))
        self.put_cap(id="two", scopes=[READONLY, CAL])

    def test_definition_validation(self):
        for override in (
            {"hosts": ["evil.example"]}, {"hosts": ["oauth2.googleapis.com"]}, {"hosts": []}, {"scopes": []},
            {"path_prefixes": ["/"]}, {"path_prefixes": []}, {"methods": ["TRACE"]}, {"methods": []},
        ):
            with self.assertRaises(ValidationError, msg=override):
                self.put_cap(id="bad", **override)
        self.service.put_item("Google", "plain", {"password": "***"})
        with self.assertRaises(ValidationError):
            self.put_cap(id="bad", backing_uri="pass://Google/plain/password")

    def test_public_catalog_hides_backing_and_secrets(self):
        blob = json.dumps(self.service.list_capabilities())
        for secret in ("pass://", REFRESH, CLIENT_SECRET, CLIENT_ID):
            self.assertNotIn(secret, blob)
        cap = self.service.list_capabilities()[0]
        self.assertEqual(cap["kind"], "google_user_oauth")
        self.assertEqual(cap["scopes"], [READONLY])


class SummaryTest(unittest.TestCase):
    def test_gmail_summaries(self):
        s = google_user.summarize_user_request("gmail.googleapis.com", "GET", SEARCH, None, [READONLY])
        self.assertEqual(s, 'read Gmail: search "from:vet.example.com" (metadata)')
        s = google_user.summarize_user_request("gmail.googleapis.com", "GET", MESSAGES + "/m1/attachments/ANGjdJ8x", None, [READONLY])
        self.assertEqual(s, "download Gmail attachment ANGjdJ8x of message m1")
        s = google_user.summarize_user_request("gmail.googleapis.com", "GET", MESSAGES, None, [READONLY])
        self.assertIn("NO search filter", s)
        s = google_user.summarize_user_request("gmail.googleapis.com", "GET", MESSAGES + "/m1?format=full", None, [READONLY])
        self.assertEqual(s, "read Gmail message m1 (full)")

    def test_send_and_modify_read_as_dangerous(self):
        s = google_user.summarize_user_request("gmail.googleapis.com", "POST", MESSAGES + "/send", "{}", [SEND])
        self.assertTrue(s.startswith("DANGEROUS"), s)
        self.assertIn("SEND an email as you", s)
        # A write scope makes even a read-shaped call read as dangerous.
        modify = "https://www.googleapis.com/auth/gmail.modify"
        s = google_user.summarize_user_request("gmail.googleapis.com", "GET", SEARCH, None, [READONLY, modify])
        self.assertTrue(s.startswith("DANGEROUS (scopes gmail.modify)"), s)
        self.assertFalse(google_user.summarize_user_request("gmail.googleapis.com", "GET", SEARCH, None, [READONLY]).startswith("DANGEROUS"))


class FlowTest(Base):
    def test_no_authority_until_human_approves(self):
        with self.assertRaises(PermissionDenied):
            self.invoke()
        req = self.request()
        self.assertEqual(req["status"], "pending")
        with self.assertRaises(PermissionDenied):
            self.invoke()
        self.assertEqual(self.fake.token_calls, [])
        self.assertEqual(self.fake.api_calls, [])

    def test_pending_card_is_plain_english_and_bound(self):
        req = self.request()
        card = self.service.pending_access()[0]
        self.assertEqual(card["id"], req["id"])
        self.assertEqual(card["summary"], 'read Gmail: search "from:vet.example.com" (metadata)')
        self.assertEqual(card["url"], "https://gmail.googleapis.com" + SEARCH)
        self.assertEqual(card["host"] if "host" in card else "gmail.googleapis.com", "gmail.googleapis.com")
        self.assertTrue(card["authority_digest"].startswith("ad1_"))
        self.assertEqual(card["agent_name"], "hermes-mail")

    def test_refresh_exchange_and_bearer_injection(self):
        self.approve(self.request())
        result = self.invoke()
        self.assertEqual(result["status"], 200)
        form = self.fake.token_calls[0]
        self.assertEqual(form["grant_type"], "refresh_token")
        self.assertEqual(form["scope"], READONLY)  # narrowed to the capability's scopes, not the whole grant
        call = self.fake.api_calls[0]
        self.assertEqual(call["auth"], "Bearer " + self.fake.issued[0])
        self.assertEqual((call["host"], call["path"], call["method"]), ("gmail.googleapis.com", MESSAGES, "GET"))
        self.assertEqual(urllib.parse.parse_qs(call["query"]), {"q": ["from:vet.example.com"], "format": ["metadata"]})
        # Gmail data comes back as-is; the token echo is concealed.
        body = json.loads(result["body"])
        self.assertEqual(body["messages"], [{"id": "m1", "threadId": "t1"}])
        self.assertNotIn(self.fake.issued[0], json.dumps(result))

    def test_query_is_bound_into_the_approval(self):
        self.approve(self.request(uses=3))
        with self.assertRaises(PermissionDenied):
            self.invoke(path=MESSAGES + "?q=from%3Aeveryone&format=full")
        with self.assertRaises(PermissionDenied):
            self.invoke(path=MESSAGES)
        self.assertEqual(self.fake.api_calls, [])
        self.assertEqual(self.invoke()["status"], 200)

    def test_host_path_method_and_body_enforcement(self):
        with self.assertRaises(PermissionDenied):
            self.request(path="/gmail/v1/users/me/settings/filters")
        with self.assertRaises(PermissionDenied):
            self.request(method="POST", body="{}")
        with self.assertRaises(PermissionDenied):
            self.request(host="drive.googleapis.com")
        with self.assertRaises(ValidationError):
            self.request(path=MESSAGES + "/../settings/filters")
        with self.assertRaises(ValidationError):
            self.request(path=MESSAGES + "?q=x#frag")
        self.approve(self.request(uses=5))
        with self.assertRaises(PermissionDenied):
            self.invoke(body="{}")  # body bound (none approved)
        with self.assertRaises(PermissionDenied):
            self.invoke(method="POST")
        with self.assertRaises(PermissionDenied):
            self.invoke(path=MESSAGES + "/m1")
        with self.assertRaises(PermissionDenied):
            self.invoke(host="drive.googleapis.com")
        self.assertEqual(self.fake.api_calls, [])
        self.assertEqual(self.invoke()["status"], 200)

    def test_body_hash_bound_for_post_capability(self):
        self.put_cap(id="gmail.drafts", scopes=[READONLY], methods=["POST"], path_prefixes=["/gmail/v1/users/me/drafts"])
        p = "/gmail/v1/users/me/drafts"
        self.approve(self.request(cap="gmail.drafts", path=p, method="POST", body='{"a":1}'))
        with self.assertRaises(PermissionDenied):
            self.invoke(cap="gmail.drafts", path=p, method="POST", body='{"a":2}')
        self.assertEqual(self.invoke(cap="gmail.drafts", path=p, method="POST", body='{"a":1}')["status"], 200)
        self.assertEqual(self.fake.api_calls[0]["body"], '{"a":1}')

    def test_agent_host_ceiling_applies(self):
        narrow = self.service.create_agent(
            "narrow", scopes=["capability.request", "capability.invoke"], vault_refs=[], item_refs=[],
            allowed_hosts=["drive.googleapis.com"], ttl_seconds=3600,
        )
        with self.assertRaises(PermissionDenied):
            self.service.request_capability(
                self.service.authenticate_agent(narrow["token"]), capability_id="gmail.readonly.search", method="GET",
                path=SEARCH, reason="x", ttl_seconds=60, max_uses=1,
            )

    def test_use_budget_enforced(self):
        self.approve(self.request(uses=1))
        self.invoke()
        with self.assertRaises(PermissionDenied):
            self.invoke()
        self.assertEqual(len(self.fake.api_calls), 1)

    def test_lease_expiry_enforced(self):
        req = self.request(uses=5)
        self.approve(req)
        self.invoke()
        self.service.db.execute("UPDATE access_requests SET expires_at=? WHERE id=?", (1, req["id"]))
        self.service.db.commit()
        with self.assertRaises(PermissionDenied):
            self.invoke()
        self.assertEqual(len(self.fake.api_calls), 1)

    def test_token_cached_per_lease_and_evicted(self):
        req = self.request(uses=3)
        self.approve(req)
        self.invoke(); self.invoke()
        self.assertEqual(len(self.fake.token_calls), 1)
        self.assertEqual(self.fake.api_calls[0]["auth"], self.fake.api_calls[1]["auth"])
        self.assertEqual(len(self.service._google_tokens), 1)
        # Exhaustion on the last use evicts.
        self.invoke()
        self.assertEqual(len(self.service._google_tokens), 0)
        # A different lease never reuses it.
        other = self.request(path=MESSAGES + "?q=x")
        self.approve(other)
        self.invoke(path=MESSAGES + "?q=x")
        self.assertEqual(len(self.fake.token_calls), 2)

    def test_revoke_drops_cached_token(self):
        req = self.request(uses=3)
        self.approve(req)
        self.invoke()
        self.assertEqual(len(self.service._google_tokens), 1)
        self.service.revoke_access(req["id"])
        self.assertEqual(len(self.service._google_tokens), 0)
        with self.assertRaises(PermissionDenied):
            self.invoke()

    def test_cache_expiry_is_min_of_token_and_lease(self):
        t = [1000.0]
        cache = google_sa.TokenCache(clock=lambda: t[0])
        cache.put(("lease",), "tok", 120)  # token 120s - 60s skew
        t[0] += 59
        self.assertEqual(cache.get(("lease",)), "tok")
        t[0] += 2
        self.assertIsNone(cache.get(("lease",)))
        # Lease shorter than the token: the service passes min(expires_in, lease_left).
        req = self.request(uses=5, ttl=90)
        self.approve(req)
        self.invoke()
        (key,) = list(self.service._google_tokens._entries)
        expires_at = self.service._google_tokens._entries[key][1]
        import time
        self.assertLessEqual(expires_at, time.time() + 90 - google_sa.TOKEN_EXPIRY_SKEW + 2)

    def test_grant_rotation_stales_lease(self):
        self.approve(self.request(uses=3))
        self.invoke()
        rotated = self.service.import_google_user("Google", "kevin-gmail", json.dumps(client_json()), REFRESH + "ROTATED", [READONLY, CAL])
        self.assertEqual(rotated["id"], self.imported["id"])
        with self.assertRaises(PermissionDenied):
            self.invoke()
        self.assertEqual(len(self.fake.api_calls), 1)
        self.assertEqual(len(self.service._google_tokens), 0)

    def test_regrant_with_fewer_scopes_blocks_approval(self):
        req = self.request()
        self.service.import_google_user("Google", "kevin-gmail", json.dumps(client_json()), REFRESH, [CAL])
        with self.assertRaises(ValidationError):
            self.approve(req)

    def test_token_exchange_failure_does_not_echo_body(self):
        self.fake.token_status = 400
        self.approve(self.request())
        with self.assertRaises(PermissionDenied) as cm:
            self.invoke()
        self.assertEqual(str(cm.exception), "Google token exchange failed with HTTP 400")
        self.assertNotIn(REFRESH, str(cm.exception))
        self.assertEqual(self.fake.api_calls, [])


class RedactionAndLeakTest(Base):
    def test_token_fields_redacted_anywhere_in_json(self):
        self.fake.api_responses[MESSAGES] = (200, {
            "messages": [{"id": "m1", "payload": {"access_token": "ya29.LEAK", "nested": [{"refresh_token": REFRESH, "id_token": "eyJ.leak"}]}}],
            "snippet": "my password is hunter2",
        })
        self.approve(self.request())
        result = self.invoke()
        blob = json.dumps(result)
        for leak in ("ya29.LEAK", REFRESH, "eyJ.leak"):
            self.assertNotIn(leak, blob)
        body = json.loads(result["body"])
        self.assertEqual(body["messages"][0]["payload"]["access_token"], "<concealed by passd>")
        self.assertEqual(body["messages"][0]["payload"]["nested"][0]["refresh_token"], "<concealed by passd>")
        self.assertEqual(body["snippet"], "my password is hunter2")  # mail content is returned as-is

    def test_literal_secrets_scrubbed_from_non_json_bodies(self):
        self.fake.api_responses[MESSAGES] = (200, f"raw {REFRESH} and {CLIENT_SECRET}".encode())
        self.approve(self.request())
        result = self.invoke()
        self.assertNotIn(REFRESH, json.dumps(result))
        self.assertNotIn(CLIENT_SECRET, json.dumps(result))

    def test_untouched_json_is_returned_as_is(self):
        raw = b'{"resultSizeEstimate": 0,  "messages": []}'
        self.fake.api_responses[MESSAGES] = (200, raw)
        self.approve(self.request())
        self.assertEqual(self.invoke()["body"], raw.decode())

    def test_secrets_never_in_audit_db_logs_or_rpc(self):
        records: list[str] = []

        class Grab(logging.Handler):
            def emit(self, record):
                records.append(record.getMessage())

        root = logging.getLogger()
        handler = Grab(level=logging.DEBUG)
        old = root.level
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        try:
            self.approve(self.request(uses=2))
            outputs = [self.invoke(), self.invoke()]
            outputs.append(self.service.list_audit(limit=1000))
            outputs.append(self.service.pending_access(status=None))
            outputs.append(self.service.access_status(self.agent_row))
            outputs.append(self.service.list_capabilities())
            outputs.append(self.service.get_capability("gmail.readonly.search") if hasattr(self.service, "get_capability") else {})
        finally:
            root.removeHandler(handler)
            root.setLevel(old)
        hay = [json.dumps(o, default=str) for o in outputs] + records
        for path in Path(self.tmp.name).rglob("*"):
            if path.is_file():
                hay.append(path.read_bytes().decode("latin-1"))
        for h in hay:
            for secret in (self.fake.issued[0], REFRESH, CLIENT_SECRET):
                self.assertNotIn(secret, h)

    def test_audit_keeps_path_but_not_query(self):
        self.approve(self.request())
        self.invoke()
        detail = self.service.list_audit(limit=1)[0]["detail"]
        self.assertEqual(detail["path"], MESSAGES)
        self.assertNotIn("vet.example.com", json.dumps(self.service.list_audit(limit=1000)))  # search terms live only in the lease


class LoginFlowTest(unittest.TestCase):
    def _browse(self, url_box):
        """Fake browser: parse the consent URL and hit the loopback redirect."""
        def emit(url):
            url_box.append(url)
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            redirect = q["redirect_uri"][0]
            def go():
                urllib.request.urlopen(f"{redirect}/?code=FAKE-AUTH-CODE&state={q['state'][0]}", timeout=5).read()
            threading.Thread(target=go, daemon=True).start()
        return emit

    def test_loopback_login_pkce_and_exchange(self):
        urls: list[str] = []
        fake = FakeGoogleUser()
        client = google_user.parse_client_json(client_json())
        refresh, scopes = google_user.run_login(client, [READONLY], emit_url=self._browse(urls), opener=fake, timeout=10)
        self.assertEqual((refresh, scopes), (REFRESH, [READONLY]))
        (url,) = urls
        parts = urllib.parse.urlsplit(url)
        self.assertEqual(f"{parts.scheme}://{parts.netloc}{parts.path}", "https://accounts.google.com/o/oauth2/auth")
        q = {k: v[0] for k, v in urllib.parse.parse_qs(parts.query).items()}
        self.assertEqual(q["code_challenge_method"], "S256")
        self.assertEqual(q["response_type"], "code")
        self.assertEqual(q["scope"], READONLY)
        self.assertEqual(q["access_type"], "offline")
        self.assertRegex(q["redirect_uri"], r"^http://127\.0\.0\.1:\d+$")
        self.assertNotIn(CLIENT_SECRET, url)
        # The verifier sent at exchange hashes to the published challenge.
        form = fake.token_calls[0]
        self.assertEqual(google_sa.b64url(__import__("hashlib").sha256(form["code_verifier"].encode()).digest()), q["code_challenge"])
        self.assertEqual(form["redirect_uri"], q["redirect_uri"])

    def test_wrong_state_is_ignored_and_denial_fails(self):
        client = google_user.parse_client_json(client_json())

        def emit_bad(url):
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            redirect = q["redirect_uri"][0]
            def go():
                try:
                    urllib.request.urlopen(f"{redirect}/?code=EVIL&state=wrong", timeout=5).read()
                except urllib.error.HTTPError:
                    pass
                urllib.request.urlopen(f"{redirect}/?error=access_denied&state={q['state'][0]}", timeout=5).read()
            threading.Thread(target=go, daemon=True).start()

        with self.assertRaises(PermissionDenied):
            google_user.run_login(client, [READONLY], emit_url=emit_bad, opener=FakeGoogleUser(), timeout=10)

    def test_timeout_and_missing_refresh_token(self):
        client = google_user.parse_client_json(client_json())
        with self.assertRaises(PermissionDenied):
            google_user.run_login(client, [READONLY], emit_url=lambda u: None, opener=FakeGoogleUser(), timeout=0.2)

        class NoRefresh(FakeGoogleUser):
            def open(self, req, timeout=None):
                return FakeResponse(200, json.dumps({"access_token": "ya29.X", "expires_in": 10, "scope": READONLY}).encode())

        with self.assertRaises(ValidationError):
            google_user.run_login(client, [READONLY], emit_url=self._browse([]), opener=NoRefresh(), timeout=10)

    def test_under_granted_scopes_rejected(self):
        client = google_user.parse_client_json(client_json())
        with self.assertRaises(ValidationError):
            google_user.run_login(client, [READONLY, CAL], emit_url=self._browse([]), opener=FakeGoogleUser(), timeout=10)  # fake grants only gmail.readonly

    def test_cli_login_prints_only_consent_url(self):
        import contextlib
        from passd import cli
        tmp = tempfile.TemporaryDirectory()
        cfg = Config.initialize(Path(tmp.name), MASTER)
        service = PassdService(cfg, cfg.derive_and_verify(MASTER))
        fake = FakeGoogleUser()
        server = PassdUnixServer(cfg.socket_path, service)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        browse = self._browse([])
        real_run = google_user.run_login
        try:
            service.create_vault("Google")
            out, err = io.StringIO(), io.StringIO()
            with mock.patch("sys.stdin", io.StringIO(json.dumps(client_json()))), \
                    mock.patch.dict("os.environ", {"PASSD_MASTER_PASSWORD": MASTER}), \
                    mock.patch.object(google_user, "run_login", lambda c, s, **kw: real_run(c, s, opener=fake, **{**kw, "emit_url": lambda u: (print("Open this URL to approve access:\n" + u), browse(u))[1]})), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = cli.main(["--data-dir", tmp.name, "item", "google-user-login", "--vault", "Google", "--title", "kevin-gmail", "--scopes", READONLY, "--timeout", "10"])
            self.assertEqual(rc, 0, err.getvalue())
            text = out.getvalue() + err.getvalue()
            for secret in (REFRESH, CLIENT_SECRET, "ya29.LOGIN-ACCESS", "eyJ.FAKE.IDTOKEN"):
                self.assertNotIn(secret, text)
            self.assertIn("https://accounts.google.com/o/oauth2/auth?", text)
            meta = json.loads(text[text.index("{"):])
            self.assertEqual(meta["scopes"], [READONLY])
            stored = service.import_google_user("Google", "kevin-gmail", json.dumps(client_json()), REFRESH, [READONLY])
            self.assertEqual(stored["id"], meta["id"])  # login stored the grant into custody
        finally:
            server.shutdown()
            server.server_close()
            service.close()
            tmp.cleanup()


class RpcTest(unittest.TestCase):
    def test_rpc_flow(self):
        tmp = tempfile.TemporaryDirectory()
        cfg = Config.initialize(Path(tmp.name), MASTER)
        service = PassdService(cfg, cfg.derive_and_verify(MASTER))
        fake = FakeGoogleUser()
        service._http_opener = fake
        server = PassdUnixServer(cfg.socket_path, service)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with mock.patch("passd.service.socket.getaddrinfo", side_effect=public_dns):
                c = PassdClient(cfg.socket_path)
                c.call("vault.create", {"name": "Google"}, admin_password=MASTER)
                params = {"vault": "Google", "title": "g", "client_json": json.dumps(client_json()), "refresh_token": REFRESH, "scopes": [READONLY]}
                with self.assertRaises(RpcError):
                    c.call("google_user.import", params)  # admin only
                with self.assertRaises(RpcError) as cm:
                    c.call("google_user.import", {**params, "client_json": "{}"}, admin_password=MASTER)
                self.assertEqual(cm.exception.code, "validation_error")
                imp = c.call("google_user.import", params, admin_password=MASTER)
                self.assertNotIn(REFRESH, json.dumps(imp))
                c.call("capability.put", {
                    "id": "gmail.readonly.search", "kind": "google_user_oauth", "backing_uri": imp["backing_uri"],
                    "scopes": [READONLY], "hosts": ["gmail.googleapis.com"], "methods": ["GET"], "path_prefixes": [MESSAGES],
                }, admin_password=MASTER)
                agent = c.call("agent.create", {"name": "a", "ttl_seconds": 3600}, admin_password=MASTER)
                req = c.call("capability.request", {"capability_id": "gmail.readonly.search", "method": "GET", "path": SEARCH, "max_uses": 1},
                             agent_token=agent["token"], reason="find the invoice")
                pending = c.call("access.pending", {}, admin_password=MASTER)
                self.assertEqual(pending[0]["summary"], 'read Gmail: search "from:vet.example.com" (metadata)')
                c.call("access.approve", {"request": req["id"]}, admin_password=MASTER)
                out = c.call("capability.invoke", {"capability_id": "gmail.readonly.search", "method": "GET", "path": SEARCH},
                             agent_token=agent["token"], reason="go")
                self.assertEqual(out["status"], 200)
                self.assertNotIn(fake.issued[0], json.dumps(out))
        finally:
            server.shutdown()
            server.server_close()
            service.close()
            tmp.cleanup()

        args = build_parser().parse_args([
            "capability", "put-google-user", "gmail.readonly.search", "--backing-uri", "pass://Google/g/google_user_grant",
            "--scope", READONLY, "--host", "gmail.googleapis.com", "--path-prefix", MESSAGES,
        ])
        self.assertEqual(args.host, ["gmail.googleapis.com"])
        self.assertEqual(args.path_prefix, [MESSAGES])


if __name__ == "__main__":
    unittest.main()
