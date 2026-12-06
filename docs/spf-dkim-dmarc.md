# SPF, DKIM and DMARC

[← Documentation](README.md)

## Inbound

```yaml
mail_auth:
  enabled: true
  enforce: true     # false: annotate and log, take no action
```

Every message on port 25 is checked and stamped with an
`Authentication-Results` header (RFC 8601):

- **SPF** (RFC 7208), full evaluation including macros. A null
  reverse-path falls back to checking the HELO name.
- **DKIM** verification (RFC 6376).
- **DMARC** (RFC 7489) with relaxed or strict alignment computed on
  the *organizational* domain via the public suffix list, so
  `a.b.example.co.uk` aligns to `example.co.uk`. `sp=` and `pct=` are
  honoured.

With `enforce: true`, `p=reject` answers `550` at DATA and
`p=quarantine` delivers into `.Spam`. A DNS temporary failure degrades
to accept: losing mail to a flaky resolver is worse than delivering
it.

## Outbound

Mail is DKIM-signed automatically once a domain has a key:

```sh
verta --generate-dkim example.com     # prints the DNS TXT record
```

```yaml
dkim:
  dir: /var/lib/verta/dkim          # <dir>/<domain>/<selector>.pem
```

RSA 2048, relaxed/relaxed canonicalisation. The selector comes from
the domain file (`dkim_selector`, default `default`).
`generate-dkim` never overwrites an existing key — run against a
domain that already has one, it re-prints the published record. A
domain without a key simply sends unsigned: signing is never a
delivery blocker.

`verta --security-check` compares the **published** key against the
local one, because a mismatch makes every signature fail and nothing
else would notice.
