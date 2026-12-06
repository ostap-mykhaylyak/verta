# SMTP and submission

[← Documentation](README.md)

## SMTP

```yaml
listeners:
  smtp:
    address: ":25"          # inbound MX
  submission:
    address: ":587"         # authenticated submission, STARTTLS
  smtps:
    address: ":465"         # authenticated submission, implicit TLS

smtp:
  max_size: 26214400        # 25 MB, advertised via EHLO SIZE
  max_recipients: 100
```

An empty address disables a listener.

Port 25 accepts mail **only for hosted domains**. Anything else gets
`554 5.7.1 relay access denied` — this is structural, not a setting.
`VRFY` and `EXPN` are permanently disabled (user enumeration), and
`AUTH` is refused outright on port 25.

Supported: `EHLO`/`HELO`, `PIPELINING`, `SIZE`, `8BITMIME`,
`SMTPUTF8`, `STARTTLS`.

## Authentication and submission

Submission requires authentication, and authentication requires TLS:
`AUTH PLAIN` and `AUTH LOGIN` are advertised only once the channel is
encrypted, so a password never crosses the wire in the clear.

The sender is checked twice: the envelope (`MAIL FROM`, refused with
`553`) and the `From` header the recipient sees (refused with `550`
after `DATA`, every address of it). Both must be the authenticated
user, or an address granted to it by `send_as`; refusals are logged as
`sender_mismatch` with `"where":"envelope"` or `"header"`. A message
with no `From` at all (a script) gets `From: <user>` added, as Postfix
and sendmail do.

```yaml
users:
  - email: mario@example.com
    maildir: /var/mail/example.com/mario
    send_as:
      - info                 # info@example.com (same domain)
      - sales@example.com
      - "@example.org"       # any address of a hosted domain
```

`send_as` only accepts domains this server hosts: sending as anyone
else's domain is spoofing, and would fail SPF and DMARC at the
destination anyway. It is refused when the configuration loads. On a
`system_user` domain, `storage.send_as` does the same for the bound
account. An alias does not grant `send_as` by itself: receiving for
`info@` and writing as `info@` are separate permissions.

DKIM signs with the key of the `From` header's domain, the one DMARC
aligns against, so a `send_as` address in another hosted domain is
signed with that domain's key.

```yaml
auth:
  max_failures: 10          # then the user AND the source IP lock out
  lockout_minutes: 15
```

Failed attempts get a progressive delay (250 ms doubling, capped at
4 s) before the reply. An unknown user costs the same time as a wrong
password, so the two cannot be told apart.
