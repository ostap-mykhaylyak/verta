# Outbound IP rotation

[← Documentation](README.md)

A server with several public IPs — or several NAT'd addresses inside an
LXD container — can spread its outbound mail across them and build
per-IP reputation. With no `egress.addresses` the server sends from the
OS default source and `server.hostname`.

```yaml
egress:
  strategy: recipient_domain    # recipient_domain | sender_domain | round_robin
  addresses:
    - address: 203.0.113.10     # public IP: its PTR, and in every domain's SPF
      helo: mail1.example.com   # EHLO name; should match this IP's reverse DNS
      bind: 10.1.0.20           # local IP to bind (see LXD below); omit on a plain host
    - address: 203.0.113.11
      helo: mail2.example.com
      bind: 10.1.0.21
      domains: [clientea.com]   # only for strategy: sender_domain
```

**Strategies**

| Strategy | Behaviour |
|---|---|
| `recipient_domain` (default) | the same destination domain always leaves from the same IP (sticky by hash) — best for reputation and warm-up |
| `sender_domain` | each hosted domain leaves from its mapped IP (`domains:`); keeps tenants' reputations separate |
| `round_robin` | the next IP in sequence, per message |

**On a plain host** each public IP is bound directly — leave `bind`
empty (it defaults to `address`).

**Inside an LXD container** the container does not hold the public IPs;
the host does, and NATs each one to an internal bridge address. So set
`bind` to the **internal** address (what verta binds) and `address` to
the **public** IP (what the world sees, used for the EHLO/PTR/SPF). On
the host, one SNAT rule per pair, e.g.:

```sh
# host: map each internal container IP to its public IP for outbound 25
iptables -t nat -A POSTROUTING -s 10.1.0.20 -p tcp --dport 25 -j SNAT --to-source 203.0.113.10
iptables -t nat -A POSTROUTING -s 10.1.0.21 -p tcp --dport 25 -j SNAT --to-source 203.0.113.11
```

**Deliverability.** For each IP: publish a **PTR** matching its `helo`,
and add the IP to **every hosted domain's SPF**
(`v=spf1 ip4:203.0.113.10 ip4:203.0.113.11 -all`). Forwarded mail uses
[SRS](aliases-forwarding-filters.md), so the SPF that matters at the
destination is the forwarding domain's — list these IPs there too.

Changing the pool takes effect on restart.
