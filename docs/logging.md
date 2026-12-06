# Logging

[← Documentation](README.md)

```yaml
log:
  dir: /var/log/verta
  # forward: "tls://logs.example.org:6514"   # remote copy, see below
```

One JSON object per line, in two files:

- `verta.log`: service lifecycle, security and admin events.
- `delivery.log`: one line per outbound delivery outcome.

```json
{"time":"2026-07-18T10:14:06Z","level":"WARN","msg":"relay denied",
 "event":"relay_denied","protocol":"smtp","session_id":"3f9a1c0b7e21",
 "ip":"203.0.113.99","from":"a@b.org","rcpt":"victim@external.org",
 "action":"reject"}
```

Events carry a stable `event` field:

| Area | Events |
|---|---|
| Mail flow | `message_in`, `message_submitted`, `message_out`, `defer`, `bounce`, `throttle` |
| Policy | `relay_denied`, `sender_mismatch`, `internal_only`, `policy_reject`, `policy_quarantine`, `spam_score`, `mail_auth`, `blacklist_hit`, `over_quota` |
| Limits | `ratelimit`, `ratelimit_out`, `reputation_block` |
| Authentication | `auth_ok`, `auth_failed`, `auth_locked`, `auth_refused`, `auth_app_password`, `auth_new_network` |
| Mailboxes | `vacation_reply`, `retention_purge`, `shared_open` |
| Alerts | `outbound_anomaly` |
| Administration | `config_loaded`, `config_reload`, `config_reload_failed`, `api_call`, `api_auth_failed`, `api_ratelimit`, `account_change` |

## Following one message

Every line of an SMTP, IMAP or POP3 connection carries the same
`session_id`, so a whole conversation comes out with one search. The
line that accepts a message carries its `message_id` and the
`queue_ids` of the copies queued for remote delivery; each delivery line
carries the same `queue_id` and `message_id`, with the MX tried, its
address, whether STARTTLS was used and the destination server's own
reply:

```json
{"time":"2026-12-05T09:12:41Z","level":"INFO","msg":"message accepted",
 "event":"message_submitted","session_id":"3f9a1c0b7e21","user":"info@example.it",
 "from":"info@example.it","rcpts":1,"message_id":"abc123@example.it",
 "queue_ids":["1764926761123456789-9f2c0a1b"]}
{"time":"2026-12-05T09:12:44Z","level":"INFO","msg":"message delivered",
 "event":"message_out","queue_id":"1764926761123456789-9f2c0a1b",
 "message_id":"abc123@example.it","from":"info@example.it",
 "rcpt":"someone@example.org","attempts":1,"mx":"mx1.example.org",
 "mx_ip":"192.0.2.25","tls":true,"reply_code":250,
 "reply":"2.0.0 Ok: queued as 4Xyz"}
```

```bash
grep -h abc123@example.it /var/log/verta/*.log
```

## Alerts

Two signals that most often mean a stolen account are written to
`verta.log` as warnings. They report; they never block (blocking is the
job of rate limits and reputation).

```yaml
alerts:
  enabled: true
  file: /var/lib/verta/alerts.json   # baselines and known networks
  min_per_hour: 50                   # never alert below this
  factor: 5                          # x the sender's usual hourly rate
  new_network: true
```

- `outbound_anomaly`: a mailbox or a domain sent, in the last hour, at
  least `min_per_hour` outgoing deliveries and more than `factor` times
  its own usual hourly rate. Deliveries are counted per remote
  recipient, so one message to 200 addresses counts 200. The usual rate
  is learned per sender (about a day of memory), so a shop that always
  sends a lot stays quiet while a mailbox that usually sends five
  raises an alert at fifty. One alert per sender per hour at most.
- `auth_new_network`: a successful login (SMTP, IMAP or POP3) from a
  network the account has never used: the /24 for IPv4, the /48 for
  IPv6. Private and loopback addresses (an internal webmail) are
  ignored; an account's first login only teaches.

The state survives restarts. Thresholds change with `verta reload`.

## Administration audit

- `api_call`: every authenticated API request, with the method, path,
  status, client IP and `key_id`, the first 8 hex digits of the key's
  SHA-256. The key itself is never logged.
- `account_change`: every account changed through the API, with the
  `action` (create, delete, password, disable, enable, vacation_set,
  vacation_off, app_password_add, app_password_revoke), the account and
  the `key_id`.
- `config_loaded` at start and `config_reload` on every reload, by
  signal or API, with a `fingerprint` of the configuration on disk and
  the `changed`, `added` and `removed` files, so "who changed what
  when" has an answer. A refused reload is `config_reload_failed`.

## Copy to a remote collector

A compromised server's local logs are the first thing to disappear.
`log.forward` copies every line, as it is written, to a syslog collector
(RFC 5424, facility mail, the JSON line as the message, the stream name
as MSGID):

| Target | Transport |
|---|---|
| `udp://host:514` | one datagram per line |
| `tcp://host:514` | octet-counted framing (RFC 6587) |
| `tls://host:6514` | TLS 1.2+, certificate verified (RFC 5425) |

The lines carry mail addresses and client IPs: outside a private
network use `tls://` (verta warns otherwise). Forwarding never slows
mail down: lines wait in a bounded queue and are dropped, and counted,
when the collector is unreachable; once it is back, a `log_forward_gap`
line tells it how many it missed. The local files remain the primary
record. The target is read at start: changing it needs a restart.

## Daily report

```bash
verta --report                 # last 24 hours
verta --report --since 168h    # last week
verta --report --quiet         # print only when something needs attention
```

The report reads the log files (rotated and compressed ones too) and
summarizes outbound mail per sender, refusals per destination with the
last reply, inbound mail, logins and failures, alerts, API use and
reloads. It opens with what needs attention: alerts, new login
networks, locked accounts and errors. From cron, mailed only when
there is something to read:

```
0 7 * * * root verta --report --quiet
```

`--json` gives the same data for a dashboard.

## Rotation and retention

`verta --init` installs `/etc/logrotate.d/verta`: daily rotation,
compressed, **kept 90 days, then deleted**. The logs are personal data
(mail addresses, client IPs): keep them only as long as you need them,
state the period in your privacy notice, and change `rotate` to change
it. `--init` never overwrites the file once it exists; `--purge` removes
it. logrotate sends `SIGHUP`, which reopens the files.
