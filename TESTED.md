# v0.3.1 test evidence

Validated on 2026-09-20 in the build container. Tests were deliberately run in bounded groups because the execution harness terminates long combined shell commands; no truncated run is counted as success.

## Backend: 50 tests

All 50 tests passed across the following modules:

| Module | Tests | Result |
| --- | ---: | --- |
| `tests.test_access_gate` | 20 | PASS, split into 10 + 10 |
| `tests.test_capabilities` | 12 | PASS, 11 completed in the bounded suite and the final long case rerun independently |
| `tests.test_persistence` | 5 | PASS |
| `tests.test_security_properties` | 4 | PASS |
| `tests.test_proton_import` | 2 | PASS |
| `tests.test_e2e` | 2 | PASS |
| `tests.test_cli_process` | 2 | PASS independently as real daemon + real CLI subprocess flows |
| `tests.test_vulnerability_regressions` | 3 | PASS |

Security/correctness cases include:

- machine API key authenticates identity but grants zero resource authority;
- normal agent catalog exposes typed capability IDs, never Proton vault/item/backing URI;
- legacy secret token cannot enumerate the typed capability catalog;
- request digest binds machine, capability version, method/path, reason, TTL and use budget;
- approval digest binds request digest, capability version, exact credential-field version and narrowed lease;
- changing a capability after request prevents approval;
- changing a capability after approval invalidates the lease;
- changing unrelated item metadata does not invalidate a credential lease;
- rotating the exact credential does invalidate it;
- rewriting/re-encrypting semantically identical item content does not burn a lease;
- exact method/path contract enforcement;
- 8 concurrent callers racing a one-use capability lease produce exactly one winner;
- 8 concurrent callers racing a one-use legacy lease produce exactly one winner;
- concurrent HITL approvals produce exactly one winner;
- cross-machine lease isolation;
- API-key rotation invalidates the old key without changing machine identity;
- revocation/deny/expiry remove authority;
- pending-request deduplication and 32-request per-machine queue bound;
- no pre-approval vault/item existence oracle;
- broker output redacts the exact injected secret if an upstream echoes it;
- capability definitions, selectors, reasons, and sensitive audit details are encrypted at rest;
- migration creates the v0.3 capability table without losing pre-existing vault data;
- owner-only state/socket permissions;
- Proton export import preserves same-named vaults by source ID;
- persistent socket sessions recover from RPC errors.


Additional v0.3.1 vulnerability regressions prove:

- unauthenticated `secret.resolve` returns the same authentication failure for existing and nonexistent selectors, closing the same-UID vault/item existence oracle;
- unauthenticated admin `broker.http` fails before DNS resolution, so it cannot be abused as a local DNS-work oracle;
- inherited `HTTP_PROXY` / `HTTPS_PROXY` values are ignored by the custody transport, so injected credentials cannot be diverted through an ambient process proxy.

## Fork adapter: 5 tests

`proton-pass-cli-selfhosted-fork-v0.3` passed:

- 2 adapter framing/TTL tests;
- machine API-key rotation contract against a real temporary `passd`;
- v0.3 typed capability request → HITL approval → secret-use invocation contract;
- legacy zero-grant request → approve → broker compatibility contract.

The typed contract verifies that the adapter never receives the private Proton backing selector.

## google_service_account capability (2026-11-26)

`tests/test_google_service_account.py`: 28 tests, all passing on Python 3.13 with no network. The OAuth/Google endpoints are an in-process fake opener and DNS is patched. Covered: the RS256 JWT verifies against the throwaway public key (claims, `kid`, `exp - iat <= 3600`, tamper rejection); invalid key JSON is rejected without echoing key material; host/scope/prefix validation; the sudo-style `summary` in `access.pending`; body/host/method/path binding; agent host ceiling; use budget and expiry; per-lease in-memory token cache, dropped on revoke, exhaustion and stale; the access token and PEM are absent from responses, audit, logging and on-disk files; `keyString`/`privateKeyData` (including nested operation responses) are redacted and stored, and readable by admin only; the reveal option; non-JSON bodies are withheld; token-exchange failure does not echo the body; re-importing the key rotates it in place and stales the lease; the RPC socket flow and CLI parser.

## google_user_oauth capability (2026-12-05)

`tests/test_google_user_oauth.py`: 35 tests, no network (fake token endpoint and Gmail, patched DNS, fake credentials). Covered: client JSON validation and stdin-only intake (no secret argv flags); import returns metadata only and nothing secret reaches disk; refresh exchange asks only for the capability's scopes; scope-subset enforcement at define, approve and invoke; host/path/method/query/body binding; agent host ceiling; use budget and expiry; per-lease in-memory token cache evicted on exhaustion, revoke and stale; token, refresh token and client secret absent from responses, audit, logging and on-disk files; token-field redaction anywhere in JSON; Gmail summaries including DANGEROUS; the loopback login (PKCE challenge matches the exchanged verifier, wrong state ignored, denial/timeout/under-granted scopes fail, CLI prints only the consent URL); the RPC socket flow.

## Google master / mint (2026-12-06)

`tests/test_google_master_mint.py`: 32 tests, no network (fake oauth2, iamcredentials, apikeys, iam and API hosts; patched DNS; fake credentials). Covered: master raw use refused at define and for secret leases; downscope subset enforced and cloud-platform refused; the master's cloud-platform token only ever sent to iamcredentials; exact `generateAccessToken` body with `lifetime <= lease` and the 1h cap; child token used only on the declared host/path; BROAD flag required and shown; API key without `apiTargets` refused; key string moved to custody and redacted; sweep deletes expired keys and custody items, is idempotent, retries failures, and resolves never-polled operations; SA key needs flag and TTL; no token or key in responses, audit, logs, listings or on disk; per-lease cache reuse and eviction; approval invalidated by definition change; CLI surface.

## Performance receipt

`benchmarks/baseline-20260918.json` was generated with 1,000 local iterations and 100 full loopback invocations. `benchmarks/compare.py` passes when comparing the baseline to itself, proving the regression-gate format is consumable.

See `BENCHMARKS.md` for measured medians and the sealed optimization boundary.

## Packaging/install proof

A wheel was built offline with the already-installed build toolchain:

```text
passd_local-0.3.1-py3-none-any.whl
SHA-256 9010aa27820934d61123995bd257b583f76655bbfb1b53a084074713105b4ffd
```

It was installed with `--no-deps --no-index` into a fresh `--system-site-packages` virtual environment; `import passd` reported `0.3.1` and the installed `passd --help` exposed the expected command surface.
