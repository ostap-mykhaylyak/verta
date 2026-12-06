# Blacklists

[← Documentation](README.md)

```yaml
blacklist:
  enabled: true
  dnsbl:                    # queried with the connecting IP
    - zen.spamhaus.org
    - b.barracudacentral.org
    - dnsbl.sorbs.net
    - dnsbl-1.uceprotect.net
  uribl:                    # queried with hostnames found in the body
    - dbl.spamhaus.org
    - multi.uribl.com
  reject_listed: false      # true: refuse a listed IP outright
  cache_minutes: 60
```

Answers are cached: list operators rate-limit, and eventually block,
heavy queriers. Only answers in `127.0.0.0/8` count as a listing, so a
wildcard-hijacking resolver cannot condemn every sender. Private and
loopback space is never queried at all — that would leak your internal
topology to the list operator.

Start with `reject_listed: false` and let listings contribute to the
spam score; turn it on once you trust your lists.
