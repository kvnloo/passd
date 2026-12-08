# One Google master, everything else minted on demand

Goal: **one master credential for Google, nothing else long-lived.** Every other
credential is minted when an approved lease needs it, with the smallest scope
that does the job, and dies with the lease (tokens) or on a timer passd enforces
(API keys, SA keys).

**No service-account private key exists anywhere in this design.** The master is
Kevin's own OAuth refresh token (the `google_user_oauth` grant), held in custody.
Service accounts are only *identities that Kevin's user may impersonate*; they
never have a key file unless you explicitly opt in to `mint_sa_key` (flagged,
TTL-bound, auto-deleted).

```
agent ──request──► passd ──(human approves exact call)──► lease
                     │
   master refresh token (custody, role: master, never usable raw)
                     │
   ┌─ downscope ─────┴─► oauth2 token endpoint, scope=<subset>        ─► Gmail etc.
   ├─ impersonate ───────► master token ─► iamcredentials generateAccessToken
   │                        (sa, scopes, lifetime<=60s, one use)         ─► child token ─► API host
   ├─ mint_api_key ──────► impersonated minter token ─► apikeys v2 create (apiTargets REQUIRED)
   │                        keyString -> custody, expires_at recorded; `passd mint sweep` deletes it
   └─ mint_sa_key ───────► (opt-in) iam keys.create, same custody + sweep
```

## Why Gmail is a downscoped user token, not a service account

A personal `gmail.com` mailbox cannot be reached by a service account: there is no
mailbox for it to own, and domain-wide delegation exists only in Google Workspace.
So Gmail (and other consumer data) can only ever be read with a *user* token. The
best available shape is: one user grant, refreshed with a narrower `scope`
(`downscope`) per capability. Cloud work (APIs, key management) goes the other
way: through service-account impersonation, which can be scoped per purpose and
holds no key.

## One-time human setup

1. **Project.** Create a GCP project (`gcloud projects create proj-example-1`).
   Enable `iamcredentials.googleapis.com`, `apikeys.googleapis.com`,
   `serviceusage.googleapis.com`, and the APIs you will use.
2. **Per-purpose service accounts, narrow roles each.** Examples:
   ```
   gcloud iam service-accounts create minter    --project proj-example-1
   gcloud iam service-accounts create yt-reader --project proj-example-1
   # minter: can create/delete API keys and enable services, nothing else
   gcloud projects add-iam-policy-binding proj-example-1 \
     --member serviceAccount:minter@proj-example-1.iam.gserviceaccount.com --role roles/serviceusage.apiKeysAdmin
   gcloud projects add-iam-policy-binding proj-example-1 \
     --member serviceAccount:minter@proj-example-1.iam.gserviceaccount.com --role roles/serviceusage.serviceUsageAdmin
   # yt-reader: whatever the YouTube-read job needs, no more
   ```
   Never `Owner`, `Editor` or `projectIamAdmin`.
   (There is intentionally no `gmail` service account; see above.)
3. **Let your user impersonate those SAs, and only those.** Per-SA, not
   project-wide:
   ```
   for SA in minter yt-reader; do
     gcloud iam service-accounts add-iam-policy-binding $SA@proj-example-1.iam.gserviceaccount.com \
       --member user:YOU@example.com --role roles/iam.serviceAccountTokenCreator
   done
   ```
4. **Log in once, as the master.** Create an OAuth *Desktop* client in the project,
   then (client JSON on stdin, passd prints only the consent URL):
   ```
   passd item google-user-login --vault Google --title master --role master \
     --scopes https://www.googleapis.com/auth/cloud-platform,https://www.googleapis.com/auth/gmail.readonly,https://www.googleapis.com/auth/userinfo.email \
     < client_secret.json
   ```
   `--role master` makes passd refuse to use this item for any raw call.

That is the only credential Kevin ever creates. Everything below is a capability
definition (admin) plus an approval (human), per use.

## Capabilities

Every capability backed by the master **must** declare `--mint`; omitting it (or
`none`) on a master-backed item is refused at define, approve and invoke time.

```
M=pass://Google/master/google_user_grant

# Gmail: master refreshed down to gmail.readonly only (cloud-platform is refused here)
passd capability put-google-user gmail.readonly.search --backing-uri $M --mint downscope \
  --scope https://www.googleapis.com/auth/gmail.readonly \
  --host gmail.googleapis.com --method GET --path-prefix /gmail/v1/users/me/messages

# YouTube read: 60s single-use token for the yt-reader SA, scope youtube.readonly, only that host
passd capability put-google-user yt.read --backing-uri $M --mint impersonate \
  --target-service-account yt-reader@proj-example-1.iam.gserviceaccount.com \
  --scope https://www.googleapis.com/auth/youtube.readonly \
  --host youtube.googleapis.com --method GET --path-prefix /youtube/v3/

# Restricted API keys that passd deletes for you after 7 days
passd capability put-google-user gcp.apikeys.mint --backing-uri $M --mint mint_api_key \
  --target-service-account minter@proj-example-1.iam.gserviceaccount.com \
  --scope https://www.googleapis.com/auth/cloud-platform --allow-broad-scope --key-ttl 7d \
  --host apikeys.googleapis.com --method GET --method POST \
  --path-prefix /v2/projects/ --path-prefix /v2/operations/
```

Rules passd enforces:

| mode | what it does | refuses |
|---|---|---|
| `downscope` | refresh the master with a subset `scope` | cloud-platform; scopes outside the master grant |
| `impersonate` | master token (only ever sent to oauth2 + iamcredentials) → `generateAccessToken` for the SA with the capability's scopes and `lifetime <= lease TTL` (max 60s; one approval = one call); the child token goes to the capability's host/path only | SA not ending in `.iam.gserviceaccount.com`; `cloud-platform` unless `--allow-broad-scope` (shown as BROAD) |
| `mint_api_key` | creates an API key; `keyString` goes to custody (redacted from the response), `expires_at` recorded | a body without `restrictions.apiTargets`; missing or out-of-range `--key-ttl` (60s to 30d) |
| `mint_sa_key` | creates an SA JSON key into custody (opt-in) | without `--allow-sa-key` and a `--key-ttl` |

## Approval card (`passd access pending`)

```
mint 1h token for sa yt-reader@proj-example-1 (scope youtube.readonly) → GET youtube.googleapis.com/youtube/v3/search?q=cats
downscope master to gmail.readonly → read Gmail: search "from:vet.example.com" (metadata)
mint API key 'youtube-data' restricted to youtube.googleapis.com, auto-delete in 7d via sa minter@proj-example-1 (scope BROAD cloud-platform)
DANGEROUS (private key material): mint a NEW SA PRIVATE KEY for sa …, auto-delete in 1h (stored into passd custody) …
```

The mint mode, scopes, target SA and token lifetime are part of the authority
digest, so changing any of them invalidates an approval.

## Sweeping minted keys

passd records resource name, custody item and `expires_at` for every key it mints
(never the key). Run this from cron/launchd; it is idempotent and a failed delete
is retried on the next run:

```
passd mint list     # ids and expiry only
passd mint sweep    # DELETE apikeys v2 / iam v1 key, then remove its custody item
```

Sweeping impersonates the capability's SA for 5 minutes, so the capability must
still exist. Every mint and every sweep step is audited (mode, scopes, target SA,
lifetime, key id, expiry; never token or key values).

## Legacy / fallback: the SA-key path (`google_service_account`)

The earlier design (`passd item import-google-sa` + `capability put-google-sa`)
stores a `credential-minter` service-account JSON key and signs RS256 JWTs in
custody. It still works and is unchanged, but a long-lived private key exists
somewhere. Prefer the master design above; keep this for environments where a
human cannot do the one-time OAuth login. The original guide is
[google-minter-sa-key.md](google-minter-sa-key.md).
