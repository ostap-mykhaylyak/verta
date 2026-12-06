# Rate limiting

[← Documentation](README.md)

Token buckets, burst equal to the rate, refilling continuously.

```yaml
rate_limit:
  inbound:                  # per source IP, per minute
    ip:
      connections_per_minute: 30
      messages_per_minute: 100
      recipients_per_minute: 500

  outbound:                 # per authenticated user, per hour
    user:
      messages_per_hour: 500
      recipients_per_hour: 1000
```

Inbound limits protect against floods and scans (`421`/`452`).
Outbound limits contain a compromised account: the credentials still
work, but the damage is bounded, and the event is logged.

Either can be disabled explicitly with `enabled: false`, which
`verta --audit` reports as a failure.

## Custom rules

Layered on top of the two built-ins, `rate_limit.rules` keys a token
bucket on any transaction **dimension**, so a limit can apply per
recipient, per recipient domain, per sender mailbox, per sender domain
or per IP:

```yaml
rate_limit:
  # ...inbound / outbound above...
  rules:
    - by: recipient_domain     # don't hammer any one destination
      messages: 200            # whole messages…
      window: 1h               # …per this window (Go duration; default 1h)
    - by: recipient_domain     # …but allow more to Gmail (override)
      match: gmail.com
      messages: 1000
    - by: recipient            # protect a mailbox from a bombing run
      direction: inbound
      recipients: 100          # count RCPTs, not messages
    - by: sender_mailbox       # a trusted bulk sender gets more headroom
      match: newsletter@example.com
      direction: outbound
      messages: 5000
```

| Field | Meaning |
|---|---|
| `by` | dimension: `ip`, `sender_domain`, `sender_mailbox`, `recipient`, `recipient_domain` |
| `match` | pin the rule to one value — an **override** that replaces the generic limit for it; omit for a generic rule (one bucket per distinct value) |
| `direction` | `inbound` or `outbound`; omit for both |
| `window` | Go duration (`1h`, `10m`, `30s`); default `1h` |
| `messages` | whole-message budget (a message to several recipients in one domain counts once per domain) |
| `recipients` | RCPT budget (each recipient counts) |

Recipient dimensions are enforced at `RCPT`/`DATA` on both port 25 and
submission; sender and IP dimensions likewise. A denied transaction gets
`452` and is logged with the dimension that tripped. An invalid rule is a
startup warning, not a fatal error.
