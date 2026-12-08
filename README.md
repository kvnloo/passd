# passd-local v0.3.1

`passd` is a small encrypted credential-custody service for AI agents. The v0.3 design is intentionally narrower than a password-manager API:

- agents authenticate as stable machine identities;
- machine identity grants **no credential authority**;
- agents request named **typed capabilities**, not vault items;
- a human approves an exact, short-lived/use-limited lease;
- `passd` uses the backing credential without returning it whenever possible.

The full Proton vault can be imported, but importing a credential does **not** make it agent-accessible. A secret becomes requestable only when an administrator explicitly maps it to a capability.

## The v0.3 invariant

```text
Proton / human vault
        |
        | one-way snapshot import
        v
  encrypted passd custody
        |
        | admin-only mapping
        v
  capability: openrouter.infer
        |
        | machine requests exact method/path + TTL/use budget
        v
  pending authority request
        |
        | human approve / deny
        v
  ephemeral lease
        |
        | secret stays inside custody process
        v
  provider API response -> agent
```

The normal agent path never needs `pass://Personal/OpenRouter/password` and never needs vault enumeration.

## Why capabilities instead of vault access

A password manager is organized around *where a secret is stored*. An agent should be organized around *what operation it is allowed to perform*.

Bad agent-facing primitive:

```text
pass://Personal/OpenRouter/password
```

Preferred primitive:

```text
openrouter.infer
```

The capability definition privately binds:

- exact backing credential field;
- destination scheme/hostname/port;
- allowed HTTP method(s);
- path prefix;
- secret-injection header/prefix;
- static headers;
- timeout.

Only the capability ID and non-secret public contract are visible to the agent.

## Install

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e .
```

Python 3.11+ and `cryptography` are required.

## Initialize / serve

```bash
export PASSD_MASTER_PASSWORD='use-a-real-secret-source-in-production'
passd init
passd serve
```

The local daemon uses an owner-only Unix socket (`0600`). Data directory is `0700`; config/database are `0600`.

For high-assurance use, do **not** colocate custody with coding agents. See [`REMOTE_CUSTODY.md`](REMOTE_CUSTODY.md).

## Import credentials

```bash
passd sync import-proton 'Proton Pass_export_....zip'
```

The Proton bridge is one-way/upsert-only. It does not call Proton's paid CLI service or bypass Proton production entitlement checks.

Manual local example:

```bash
passd vault create Personal
passd item put-login \
  --vault Personal \
  --title OpenRouter \
  --password-file /secure/path/openrouter-key
```

Vault/item commands are admin/migration surfaces. New agent integrations should use capabilities.

## Define one requestable capability

Admin side:

```bash
passd capability put-http openrouter.infer \
  --description 'OpenRouter inference' \
  --backing-uri 'pass://Personal/OpenRouter/password' \
  --host openrouter.ai \
  --method POST \
  --path-prefix /api/v1/chat/completions \
  --static-header 'Content-Type=application/json'
```

A capability version is a root-keyed HMAC over its complete private definition. The public `cv1_...` version therefore changes whenever the contract/backing changes, but it cannot be used offline to confirm guesses about hidden vault selectors.

## Create an AI machine identity

```bash
passd agent create hermes --expiration 1d
```

v0.3 defaults to:

```text
capability.request
capability.invoke
```

It does not default to vault metadata, `secret.use`, or `secret.reveal`.

The returned `pda_...` token authenticates the machine only. No capability is approved by possession of the token.

## Agent workflow

```bash
export PASSD_AGENT_TOKEN='pda_...'
export PASSD_AGENT_REASON='Current coding task needs one OpenRouter inference call'
```

Discover intentionally requestable operations:

```bash
passd capability list
```

The catalog contains the capability ID and public contract, not `pass://` backing selectors.

Before approval, invocation fails:

```bash
passd capability invoke openrouter.infer \
  --method POST \
  --path /api/v1/chat/completions \
  --body '{"model":"...","messages":[]}'
# permission_denied
```

Request exact authority:

```bash
passd capability request openrouter.infer \
  --method POST \
  --path /api/v1/chat/completions \
  --expiration 5m \
  --uses 1
```

The request receives an immutable `ad1_...` authority digest binding machine identity, capability ID/version, method, path, reason, requested TTL, and requested use budget.

## Human gate

Trusted side:

```bash
passd access pending
passd access approve req_... --expiration 2m --uses 1
# or
passd access deny req_... --note 'Not needed for this task'
```

Approval can only narrow the requested TTL/use budget.

The resulting approval record binds:

```text
machine identity
+ request digest
+ capability version
+ exact credential-field version
+ exact method/path
+ expiration
+ atomic use budget
```

A capability-definition change or actual credential rotation makes the lease `stale`. Editing unrelated item metadata does not.

## Invoke without revealing the credential

```bash
passd capability invoke openrouter.infer \
  --method POST \
  --path /api/v1/chat/completions \
  --body @request.json
```

(`passd` CLI uses `--body-file request.json`; `@...` above is conceptual.)

Actual CLI:

```bash
passd capability invoke openrouter.infer \
  --method POST \
  --path /api/v1/chat/completions \
  --body-file request.json
```

`passd` injects the credential on the custody side and returns the provider response. The secret is never returned as a separate field, redirects are disabled, and exact secret echoes are redacted.

## Google service-account capabilities (`google_service_account`)

For Google Cloud admin APIs passd holds a service-account JSON key and mints OAuth access tokens inside custody. Agents never see the private key or the access token, and every call needs a human-approved lease, like a `sudo` prompt.

```bash
passd item import-google-sa --vault Google --title credential-minter --key-file minter.json
passd capability put-google-sa gcp.apikeys.create \
  --backing-uri 'pass://Google/credential-minter/service_account_json' \
  --scope https://www.googleapis.com/auth/cloud-platform \
  --host apikeys.googleapis.com \
  --method POST --method GET \
  --path-prefix /v2/projects/PID/locations/global/keys --path-prefix /v2/operations \
  --response-secret-field keyString
```

At invoke time passd signs an RS256 JWT (`iss`/`sub` = `client_email`, `aud` = `token_uri`, `exp - iat <= 3600`) with the SA key, exchanges it at `https://oauth2.googleapis.com/token`, which is the only token endpoint it accepts, and injects `Authorization: Bearer …` into the approved request. Google approvals are single-use, so the token is minted for that one call only and never reused.

Differences from `http_secret`:

- **Body-bound leases.** The request stores the SHA-256 of the exact body. `access pending` shows a readable `summary` (e.g. `create API key 'yt' restricted to youtube.googleapis.com in project PID`), the full `url`, a `body_preview`, and `body_sha256`.
- **Several hosts and path prefixes** per capability. Hosts must be `*.googleapis.com`. Pass `--host` on request/invoke when there is more than one.
- **Response hygiene.** Fields named in `response_secret_fields` (default `keyString`, `privateKeyData`) are moved into custody as new items. In the agent response they become `passd-redacted:pass://VAULT/itm_…/FIELD`, and the references are listed in `custody_refs` and in the audit log. If the provider returns a non-JSON body, passd withholds it. `--reveal-response-secrets` returns the values as well; the default is redact + store.

The full GCP role list, the three recommended capabilities and the approval walkthrough are in [examples/google-minter-sa-key.md](examples/google-minter-sa-key.md).

## Google user-OAuth capabilities (`google_user_oauth`)

For Gmail and other user-scoped Google APIs, passd holds an OAuth **Desktop** client JSON plus a refresh token and mints access tokens inside custody. Agents never see the refresh token, the client secret or the access token, and every call needs a human-approved lease.

```bash
# Secrets come from STDIN only: client JSON first, then the refresh token. No argv secrets.
{ cat client_secret.json; echo; cat refresh-token.txt; } | passd item import-google-user --vault Google --title kevin-gmail --scopes https://www.googleapis.com/auth/gmail.readonly
# or let passd run the loopback login (PKCE, 127.0.0.1 random port); it prints only the consent URL
passd item google-user-login --vault Google --title kevin-gmail --scopes https://www.googleapis.com/auth/gmail.readonly < client_secret.json
passd capability put-google-user gmail.readonly.search \
  --backing-uri 'pass://Google/kevin-gmail/google_user_grant' \
  --scope https://www.googleapis.com/auth/gmail.readonly \
  --host gmail.googleapis.com --method GET --path-prefix /gmail/v1/users/me/messages
```

passd exchanges the refresh token at `https://oauth2.googleapis.com/token` (the only endpoint it accepts), asking only for the capability's scopes, which must be a subset of the stored grant's. Each approval is single-use: the access token is minted for that one call, never reused for another request, and dropped after use.

Differences from `google_service_account`: the exact query string (for example a Gmail search) is bound into the lease; responses are returned as-is, but any `access_token`/`refresh_token`/`id_token` field is redacted; there is no minted-secret custody. `access pending` shows a plain-English `summary` such as `read Gmail: search "from:example.com" (metadata)`; anything using `gmail.send`/`gmail.modify`-style scopes, or a non-GET method, reads as `DANGEROUS`. See [examples/gmail-reader.md](examples/gmail-reader.md).

## Legacy compatibility

v0.2 exact-selector APIs remain available for migration/tests:

- `access request pass://...`
- `broker-http`
- `secret.resolve`
- optional `metadata.read`, `secret.use`, `secret.reveal` machine scopes.

They are not the recommended AI-native interface. A default v0.3 agent lacks those scopes.

## One Google master, everything else minted (`--role master`, `--mint`)

Instead of a service-account key, keep **one** Google master in custody: your own `google_user_oauth` grant, logged in once with `passd item google-user-login --role master --scopes cloud-platform,gmail.readonly,userinfo.email`. The master is never usable for a raw API call. A capability backed by it must declare a mint mode, and passd refuses `--mint none` on a master:

- `downscope`: refresh the master with a narrower `scope` (never cloud-platform). Used for Gmail, which service accounts cannot reach.
- `impersonate`: the master's cloud-platform token is sent only to `oauth2.googleapis.com` and `iamcredentials.googleapis.com`, to mint a child token for a declared service account (`--target-service-account`) with exactly the capability's scopes and `lifetime <= 60s`. cloud-platform for a child needs `--allow-broad-scope` and reads as BROAD on the approval card.
- `mint_api_key` / `mint_sa_key`: create a restricted API key (`restrictions.apiTargets` required) or, with `--allow-sa-key`, a service-account key. Both need `--key-ttl`; the key goes to custody and `passd mint sweep` deletes it at Google and in custody when it expires.

Google approvals are single-use: one approval covers one exact request and exactly one call (`max_uses` must be 1, approval window capped at 10 minutes). Child tokens live at most 60s, are in-memory, and are never reused across calls. Every mint is audited (mode, scopes, target SA, lifetime, key id, expiry; never values). Full guide: [examples/google-minter.md](examples/google-minter.md); the earlier SA-key guide is [examples/google-minter-sa-key.md](examples/google-minter-sa-key.md).

## Authority kernel alignment

The important reusable object is not a vault. It is:

```text
principal -> immutable request digest -> human decision -> bounded lease -> receipt
```

That contract should also back privileged local actions such as your `hermes-privilege-broker`. Do **not** merge root execution and credential custody into one process. See [`AUTHORITY_CONTRACT.md`](AUTHORITY_CONTRACT.md) and [`INTEGRATION_MAP.md`](INTEGRATION_MAP.md).

## Sensitive documents and raw PII

`passd` deliberately does **not** store PDFs, bank statements, tax documents, or authenticated browser sessions.

Sensitive workflows use a separate private execution zone:

```text
frontier Hermes
  -> typed request
  -> private executor
       + passd credentials
       + external document system
       + local-only model when needed
       + deterministic domain engine
  -> sanitized receipt
  -> frontier Hermes
```

This keeps credential custody, document lifecycle, and raw-PII reasoning independently replaceable while preserving the same authority vocabulary. See [`PRIVATE_EXECUTION.md`](PRIVATE_EXECUTION.md) and [`INTEGRATION_MAP.md`](INTEGRATION_MAP.md).

## Latency optimization kernel

```bash
PYTHONPATH=. python benchmarks/bench_capability.py --json
```

Same-host regression comparison:

```bash
python benchmarks/compare.py baseline.json candidate.json --max-regression-pct 20
```

or:

```bash
PASSD_BENCH_BASELINE=baseline.json benchmarks/run_kernel.sh candidate.json
```

The benchmark receipt is deliberately separate from the security ledger. z0intelligence/Evolution Lab may optimize implementation mechanics, but benchmark automation has no authority to weaken capability meaning, TTLs, use budgets, or HITL requirements.

See [`BENCHMARKS.md`](BENCHMARKS.md).

## Tests

```bash
python -m unittest discover -s tests -v
```

The suite includes legacy v0.2 regressions plus typed-capability TDD, concurrency, migrations, encrypted-at-rest checks, process-level CLI tests, and exact version invalidation.

## High-assurance deployment

The strongest practical boundary for your use case is physical/process separation:

```text
AGENT HOST (assume root compromise)      CUSTODY HOST
Hermes / OMP / Codex                     passd
sudo privilege broker                    encrypted vault + root key
machine API key                          outbound secret-use broker
NO vault root key              --->      NO coding-agent execution
```

If the agent host is fully compromised, the attacker can impersonate that machine and abuse currently active leases. It still cannot decrypt unrelated vault contents because those keys never exist on the compromised host.

Same-host `sudo/root` cannot be made cryptographically unable to inspect a same-host userspace vault process. If root-compromise resistance matters, remote custody is not optional.

## v0.3.1 hardening

The first bypass-focused review after v0.3 closed two local attack surfaces without widening the architecture: admin authentication now happens before selector/DNS work, and the custody HTTP client ignores inherited proxy environment variables. See `TESTED.md` and `SECURITY.md`.
