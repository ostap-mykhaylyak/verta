# Per-domain and per-mailbox outbound policy

[← Documentation](README.md)

The source IP ([Outbound IP rotation](outbound-ip.md)), the sending rate
([Rate limiting](rate-limiting.md)) and the pacing
([Outbound queue](outbound-queue.md#pacing)) can
also be set **per hosted domain** and **per individual sending mailbox**,
right in the domain file, under an `outbound` block. The most specific
setting wins: **mailbox → domain → global**.

```yaml
# /etc/verta/domains/clientea.com.yaml
name: clientea.com

# Whole-domain outbound policy.
outbound:
  egress_ip: 203.0.113.10          # this domain sends from this IP…
  rate:                            # …no more than this many per hour…
    messages_per_hour: 1000
    recipients_per_hour: 5000
  throttle:                        # …and paced toward picky destinations
    - to: gmail.com
      interval: 5s

users:
  - email: bulk@clientea.com
    maildir: /var/mail/clientea.com/bulk
    outbound:                      # this mailbox overrides the domain
      egress_ip: 203.0.113.11
      rate:
        messages_per_hour: 20000
      throttle:
        - to: "*"
          messages: 100
          window: 1m
```

- **`egress_ip`** pins outbound mail to one IP from the
  [egress pool](outbound-ip.md) (it must be one of
  `egress.addresses`). A mailbox pin wins over its domain's; without
  either, the global egress strategy applies.
- **`rate`** caps the sender's outbound volume (per hour). It compiles
  into the same engine as the [rate-limit rules](rate-limiting.md#custom-rules), as an
  outbound cap keyed on the sender domain or mailbox.
- **`throttle`** paces that sender's delivery toward destinations, with
  the same fields as the global [pacing](outbound-queue.md#pacing). The per-sender pace is
  independent of, and combines with, any global `per_ip` pace — a
  delivery waits for whichever bucket is emptier.

This is what lets one server host many tenants with separate outbound
identities: give each domain (or a heavy mailbox) its own IP, its own
sending ceiling, and its own cadence toward the big receivers.
