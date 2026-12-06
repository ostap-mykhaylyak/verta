# Reputation and warm-up

[← Documentation](README.md)

```yaml
reputation:
  enabled: true
  file: /var/lib/verta/reputation.json
  warmup:
    enabled: true
    day1: 100
    day7: 2000
    full_per_day: 50000
```

Every local sender and domain carries a score from 0 to 100, starting
at 50. Successful deliveries and passing authentication raise it;
bounces, spam complaints, blacklist appearances and anomalous sending
lower it. Scores **decay back toward 50** over time, so an old
incident does not haunt a sender forever and a long-quiet good sender
does not keep a reputation it no longer earns.

A sender whose score collapses is refused with `450` until it
recovers.

Warm-up ramps a new domain's daily allowance along the configured
curve over 30 days. Sending 50 000 messages on day one from a fresh
domain is the fastest way to get an IP blocked; the ramp makes that
impossible by construction.
