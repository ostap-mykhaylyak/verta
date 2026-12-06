# Outbound queue

[← Documentation](README.md)

```yaml
queue:
  dir: /var/lib/verta/queue
  max_attempts: 10
```

One JSON envelope per recipient, written atomically, surviving
restarts. Delivery resolves the destination MX (falling back to the
domain itself per RFC 5321) and uses STARTTLS opportunistically.

- **4xx or a network error** → retry with exponential backoff, 1 minute
  doubling to a 4-hour cap.
- **5xx** → immediate bounce (RFC 3464 delivery status notification).
- **Retries exhausted** → bounce.

A message with a null reverse-path is never bounced, which is what
stops two servers from bouncing at each other forever.

## Pacing

`queue.throttle` holds messages toward a destination and releases them
at a maximum rate — the opposite of the [rate-limit rules](rate-limiting.md#custom-rules),
which *reject*: pacing *delays*, keeping the message queued until a token
frees. Useful when a receiver throttles a firehose (or greylists it) and
a steady trickle gets through where a burst does not.

```yaml
queue:
  dir: /var/lib/verta/queue
  max_attempts: 10
  throttle:
    - to: gmail.com     # at most one message to Gmail every 5 seconds
      interval: 5s
    - to: gmail.com     # ...and no more than one per egress IP per 5s
      interval: 5s
      per_ip: true
    - to: "*"           # everything else: 60 per minute
      messages: 60
      window: 1m
      # burst: 10       # optional: allow 10 back-to-back, then pace
```

`to` is a destination domain, or `*` for the default. The rate is either
`interval` (a Go duration — "one every 5s", the simplest form) or
`messages` per `window`; `burst` is how many may go back-to-back before
the pacing bites (default: one window's worth). `per_ip: true` applies
the limit **independently to each [egress IP](outbound-ip.md)** —
useful with rotation, so every IP keeps its own steady rate toward a
picky destination.

A held message keeps its place and its attempt count — it is a delay,
not a failure. The scheduler wakes as soon as the next message is due,
so a `5s` spacing is honoured to the second, not rounded to the retry
interval. Pacing can also be set **per domain and per mailbox** — see
[Per-domain and per-mailbox outbound policy](outbound-policy.md).
