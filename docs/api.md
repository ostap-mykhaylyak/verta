# Administrative API

[← Documentation](README.md)

```yaml
api:
  enabled: true
  address: ":8443"
  keys:
    - "0123456789abcdef0123456789abcdef0123456789abcdef"
```

HTTPS with **static API keys only** — no JWT, no sessions, no refresh
flow. Enabling the API without keys is a startup error, and the
listener does not start without a certificate.

```
GET  /health              liveness, the only unauthenticated endpoint
GET  /api/v1/status       version, uptime, domain/user counts, queue depth
GET  /api/v1/domains      hosted domains
GET  /api/v1/users        mailboxes (never any password material)
GET  /api/v1/reputation   sender scores, worst first
POST /api/v1/reload       re-read the configuration
```

With `api.allow_writes: true` the API also changes accounts:

```
POST   /api/v1/users                          {"email", "password"?, "quota"?}
DELETE /api/v1/users/{email}                  the mail on disk is kept
PUT    /api/v1/users/{email}/password         {"password"?}
POST   /api/v1/users/{email}/disable
POST   /api/v1/users/{email}/enable
PUT    /api/v1/users/{email}/vacation         {"from", "until", "subject", "body", "days"}
DELETE /api/v1/users/{email}/vacation
POST   /api/v1/users/{email}/app-passwords    {"name", "protocols"?, "expires"?}
DELETE /api/v1/users/{email}/app-passwords/{name}
```

```sh
curl -X POST -H "Authorization: Bearer $KEY" \
  -d '{"name":"phone","protocols":["imap","smtp"]}' \
  https://mail.example.com:8443/api/v1/users/mario@example.com/app-passwords
```

Writes are off by default, so a leaked key can only read until they are
turned on. Passwords are hashed by verta; when none is given (a new
account, a password reset, every app password) a strong one is
generated and returned once in the response, never stored or logged in
clear. Each change edits the domain file as a YAML tree, so comments
and order survive (indentation becomes two spaces); it is checked with
the whole configuration before anything is written, so a change can
never take a domain offline or break the next reload (`422` with the
reason); then the file is replaced atomically, keeping its owner and
permissions, and the daemon reloads. Every change is logged as
`account_change` with the action, the account and the `key_id`.

```sh
curl -H "Authorization: Bearer $KEY" https://mail.example.com:8443/api/v1/status
```

`X-API-Key` is accepted as an alternative header. Keys are compared in
constant time, and authentication attempts are rate limited per source
IP so the API cannot be used as a key-guessing oracle. Generate keys
with `openssl rand -hex 32`.
