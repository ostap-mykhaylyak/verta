# Status and diagnostics

[← Documentation](README.md)

## Status

`verta --status` asks the running daemon what it is doing:

```
verta v0.10.0  mail.example.com
  pid 2841, up 6d3h12m

Listeners
  smtp         :25
  submission   :587
  imaps        :993

TLS
  example.com, studenti.ente.it

Domains (2, 34 mailboxes)
  example.com                    virtual       28 mailbox(es)  dkim
  studenti.ente.it               virtual        6 mailbox(es)  unsigned

Mail since start
  inbound     18422 received, 91 rejected, 1204 spam, 3317 relay denied
  submission  2210 accepted, 2214 auth ok, 63 auth failed
  outbound    2198 delivered, 9 deferred, 3 bounced
  queue       9 waiting
```

It reads a unix socket at `/run/verta/verta.sock`, so it needs no
credentials and cannot be reached from another machine — the
administrative API remains the remote interface. `--json` gives the
same data for scripts. A failed reload and any configuration warning
are reported here too, so a half-applied change is visible without
reading the log.

## Diagnostics

```sh
verta --audit            local configuration and permissions, no network
verta --security-check   probe the live deployment
verta --container-check  verify a containerized deployment's identity
```

**`audit`** inspects only this machine, so it is safe to run anywhere:
configuration posture, credentials, and file permissions — including
that DKIM private keys are not readable beyond their owner.

**`security-check`** exercises the running server: an actual
open-relay attempt (reading the configuration is not evidence, a `554`
is), `AUTH` refused on port 25, `VRFY`/`EXPN` disabled, TLS
certificates and expiry, MX/SPF/DKIM/DMARC per domain with the
published DKIM key compared to the local one, forward-confirmed
reverse DNS, and the blacklist status of your sending IP. Use
`--host` to probe an address other than `server.hostname`, which is
what you want during installation.

**`container-check`** verifies the public identity end to end,
including a worked example of the address substitution.

All three exit `1` when a check fails — warnings alone do not — so
they drop into monitoring as they are.

## Understanding the configuration

Rules stack up: mailbox, domain, global settings, aliases, catch-all.
Two commands answer from the configuration on disk, without sending
anything:

```
$ verta --explain mario@example.com
mario@example.com
  what it is     a mailbox
  delivers to    mario@example.com  /var/mail/example.com/mario  (1 filters)
  reached by     alias info@example.com
  reached by     alias staff@example.com

  account
    state        active
    password     set
    app password phone  imap,smtp  until 2027-06-30
    sends as     info@example.com
    quota        2G (domain 10G)
    send limit   500 msg/h, 1000 rcpt/h (global)
    vacation     ACTIVE  2026-12-22 .. 2027-01-06  one reply per sender every 7 days
    retention    Spam 30d
    retention    Trash 7d
    filter       1. if from "newsletter" -> folder "News"
    can open     info@example.com as Shared.info (read-write)
```

```
$ verta --test-filter --from noreply@shop.example mario@example.com < message.eml
mario@example.com (mailbox)

  mario@example.com
    matched      1. if from "newsletter" -> folder "News"
    result       folder News
    vacation     no reply: robot_sender
```

`--test-filter` takes the address the message is sent to, so an alias
shows every mailbox it fans out to; `--from` also checks whether the
out-of-office reply would go out. Both accept `--json`.
