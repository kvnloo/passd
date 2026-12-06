# Gmail reader: agents search mail only when you approve each search

Goal: an agent can read specific Gmail messages as you without ever holding your
OAuth refresh token, client secret or access token. Each call is a passd
capability request that you approve, like a privilege prompt. No agent gets a
standing search over your mailbox.

```
agent ──capability.request──▶ passd (pending: read Gmail: search "from:example.com" (metadata))
you   ──access approve──────▶ passd (lease: exact host/path/query, TTL, use budget)
agent ──capability.invoke───▶ passd ── refresh_token grant ─▶ oauth2.googleapis.com/token
                                     ── Bearer <token> ────▶ gmail.googleapis.com
agent ◀── Gmail response (any access/refresh/id token field redacted)
```

## 1. One-time Google setup (you, Cloud Console)

1. In a project you own, enable the Gmail API and create an OAuth client of
   type **Desktop app**. Download its JSON (`client_secret_....json`).
2. Add yourself as a test user on the consent screen (or publish it).

## 2. Store the grant in custody (you; secrets via stdin only)

Let passd run the login. It prints only a consent URL; open it in your browser:

```bash
passd item google-user-login --vault Google --title kevin-gmail \
  --scopes https://www.googleapis.com/auth/gmail.readonly < client_secret.json
```

Or import a refresh token you already hold (client JSON first, token second):

```bash
{ cat client_secret.json; echo; pbpaste; } | passd item import-google-user \
  --vault Google --title kevin-gmail --scopes https://www.googleapis.com/auth/gmail.readonly
```

Then delete `client_secret.json`. Request only `gmail.readonly`: capabilities
can narrow scopes but never widen past what you stored here.

## 3. Recommended capabilities

```bash
passd capability put-google-user gmail.readonly.search \
  --description 'Search/read Gmail (read-only), one approved query at a time' \
  --backing-uri 'pass://Google/kevin-gmail/google_user_grant' \
  --scope https://www.googleapis.com/auth/gmail.readonly \
  --host gmail.googleapis.com --method GET \
  --path-prefix /gmail/v1/users/me/messages
```

`/gmail/v1/users/me/messages` covers listing/searching, reading one message and
downloading attachments (`.../messages/<id>/attachments/<id>`). Add
`--path-prefix /gmail/v1/users/me/threads` only if you want thread reads.
Do not create capabilities with `gmail.send`, `gmail.modify` or `gmail.compose`
unless you want each send to be approved: they show as `DANGEROUS`.

## 4. How you approve

The agent asks for one exact call:

```bash
passd capability request gmail.readonly.search --method GET \
  --path '/gmail/v1/users/me/messages?q=from%3Aexample.com&format=metadata' --expiration 5m --uses 1
```

You see it in `passd access pending`:

```
summary: read Gmail: search "from:example.com" (metadata)
url:     https://gmail.googleapis.com/gmail/v1/users/me/messages?q=from%3Aexample.com&format=metadata
```

Approve with `passd access approve <request-id>` or refuse with `passd access deny`.
The lease binds that exact path and query, so the agent cannot widen the search.
Attachments show as `download Gmail attachment <id> of message <id>`. Use
`passd access revoke <request-id>` to cut a lease early.

## What the agent never gets

- the refresh token, client secret or access token (they stay in the passd process
  and are not in responses, errors, audit or logs);
- any token field Google echoes back (`access_token`, `refresh_token`, `id_token`);
- search without a human approving that search.
