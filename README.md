# verta

[![CI](https://github.com/ostap-mykhaylyak/verta/actions/workflows/ci.yml/badge.svg)](https://github.com/ostap-mykhaylyak/verta/actions/workflows/ci.yml)

Enterprise mail server in Go. A single static binary that replaces
Postfix, Dovecot and Rspamd: SMTP, IMAP and POP3, sender
authentication, spam and virus filtering, outbound reputation
management, and an administrative API.

Built for hosting providers, multi-domain mail hosting, dedicated
servers, VPS and LXD/LXC containers.

---

## Contents

- [Design principles](#design-principles)
- [Installation](#installation)
- [Configuration layout](#configuration-layout)
- [Domains and mailboxes](#domains-and-mailboxes)
- [Aliases, forwarding and filters](#aliases-forwarding-and-filters)
- [Disk quotas](#disk-quotas)
- [Account settings](#account-settings)
- [TLS certificates](#tls-certificates)
- [SMTP](#smtp)
- [Authentication and submission](#authentication-and-submission)
- [IMAP and POP3](#imap-and-pop3)
- [Outbound queue](#outbound-queue)
- [SPF, DKIM and DMARC](#spf-dkim-and-dmarc)
- [Spam filtering](#spam-filtering)
- [Antivirus](#antivirus)
- [Blacklists](#blacklists)
- [Rate limiting](#rate-limiting)
- [Outbound IP rotation](#outbound-ip-rotation)
- [Per-domain and per-mailbox outbound policy](#per-domain-and-per-mailbox-outbound-policy)
- [Reputation and warm-up](#reputation-and-warm-up)
- [Administrative API](#administrative-api)
- [Running in a container](#running-in-a-container)
- [Logging](#logging)
- [Status](#status)
- [Diagnostics](#diagnostics)
- [Understanding the configuration](#understanding-the-configuration)
- [Command reference](#command-reference)
- [DNS records](#dns-records)
- [Building](#building)

---

## Design principles

**Secure by default.** Verta cannot be configured into an open relay:
on port 25 a recipient is either a local mailbox or the transaction is
refused, and no code path exists that would relay it. Authentication
is offered only over TLS. Anything not explicitly enabled stays off,
and an insecure configuration — the admin API without keys, spam
thresholds in the wrong order, a container without a public address —
is a startup error, not a warning.

**Operable.** Every subsystem writes structured JSON events. Three
diagnostic commands verify the deployment against reality, including a
real open-relay attempt against the running server. A broken domain
file takes down that domain, not the server.

**Single binary.** Static, no runtime dependencies, `amd64` and
`arm64`.

---

## Installation

Download the bundle for your architecture, unpack it and let the
binary provision the system:

```sh
curl -LO https://github.com/ostap-mykhaylyak/verta/releases/download/v0.7.0/verta-v0.7.0-linux-amd64.tar.gz
tar xzf verta-*.tar.gz && cd verta-*
sudo ./verta --init
sudo systemctl daemon-reload
sudo systemctl enable --now verta
verta --status
```

`--init` installs the binary to `/usr/sbin/verta`, creates
`/etc/verta` with its `domains/` directory, `/var/log/verta` and
`/var/lib/verta` with the queue and DKIM directories, writes a
commented configuration and an example domain file, and installs the
systemd unit. It never overwrites an existing configuration, so
**running it again from a newer bundle is the upgrade path**:

```sh
tar xzf verta-v0.7.0-linux-amd64.tar.gz && cd verta-v0.7.0-linux-amd64
sudo ./verta --init            # replaces the binary, keeps your config
sudo systemctl restart verta
```

Verify the download first if you like:

```sh
curl -LO https://github.com/ostap-mykhaylyak/verta/releases/latest/download/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

Before the server is useful you need a hostname, a domain and a
certificate — `init` prints the steps, and:

```sh
verta --check-config
verta --audit && verta --security-check
```

will tell you what is still missing.

To remove everything verta owns — configuration, domains, logs,
queue, DKIM keys, learned spam corpus and the unit:

```sh
verta --purge          # lists what it will delete and asks first
verta --purge --yes    # unattended
```

Purge destroys the DKIM private keys and every queued message, so it
requires the confirmation to be typed in full. It stops the service,
removes the configuration, logs and state, and finally the binary
itself. Mailboxes outside those paths are not touched.

Building from source is described in [Building](#building).

---

## Configuration layout

```
/etc/verta/
├── config.yaml                    the server: listeners, TLS, policy
└── domains/
    ├── example.com.yaml           one file per hosted domain
    └── studenti.ente.it.yaml
```

Domains live outside the main configuration deliberately. Adding a
customer, changing one mailbox password or handing a domain to a
provisioning script must not mean rewriting the file that also holds
the listeners and the TLS settings — and a syntax error in one
customer's file must not take the whole server down. A domain file
that fails to parse is logged and skipped; every other domain keeps
working.

Apply any change with `verta reload` (or `systemctl reload verta`).
A configuration that fails to load is never applied: the previous one
stays active and the error is logged.

The directory can be moved:

```yaml
# /etc/verta/config.yaml
domains_dir: /etc/verta/domains
```

When unset it resolves next to the configuration file, which keeps a
staging copy self-contained.

---

## Domains and mailboxes

One file per domain. **The file name is the domain**: verta refuses a
file whose `name` key disagrees with it, so a typo cannot silently
create a domain nobody meant to host.

### Virtual mailboxes

```yaml
# /etc/verta/domains/example.com.yaml
name: example.com
dkim_selector: default

storage:
  type: virtual

users:
  - email: admin@example.com
    maildir: /var/mail/example.com/admin
    password_hash: "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$..."

  - email: info@example.com
    maildir: /var/mail/example.com/info
    password_hash: "$argon2id$v=19$m=65536,t=3,p=4$..."
```

### System-user mailboxes

A domain's mailboxes can be stored under one real Linux account — every
file owned by that account's UID and GID, honouring POSIX permissions.
With no `users` list the domain is that single account:

```yaml
# /etc/verta/domains/ostap.dev.yaml
name: ostap.dev

storage:
  type: system_user
  user: ostap
  home: /home/ostap        # optional, defaults to /home/<user>
  maildir: "{home}/mail"   # optional, {home} expands
  password_hash: "$argon2id$..."
```

Mail for `ostap@ostap.dev` then lands in `/home/ostap/mail/{cur,new,tmp}`.

**Several mailboxes, one account.** List them under `users`: each gets
its own Maildir (with `{home}` expanded to the account home), but all
files stay owned by `ostap`. This is how one Unix account holds many
addresses:

```yaml
name: ostap.dev
storage:
  type: system_user
  user: ostap
  home: /home/ostap

users:
  - email: mario@ostap.dev
    maildir: "{home}/mail/mario"      # /home/ostap/mail/mario, owned by ostap
    password_hash: "$argon2id$..."
  - email: antonio@ostap.dev
    maildir: "{home}/mail/antonio"
    password_hash: "$argon2id$..."
```

Once a `users` list is present, only those addresses exist; anything
else is rejected with `550`.

### Passwords

Never stored in clear. Generate a hash with:

```sh
verta --hash-password        # reads from stdin, prints an argon2id hash
```

Argon2id (RFC 9106 parameters) and bcrypt are accepted; any other
format is refused at load time. A mailbox without a `password_hash`
can receive mail, but nobody can log in to it — which is exactly what
you want for a catch-all or an alias target.

For a new account or an app password, `verta --generate-password`
prints a strong random password (four groups of five characters, easy
to type on a phone) together with its hash.

---

## Aliases, forwarding and filters

Beyond a plain mailbox, an address can fan out to several destinations —
other mailboxes, external addresses, or both — and mail can be sorted or
dropped on delivery. All of it lives in the domain file; a domain that
uses none of these keys behaves exactly as before.

### Aliases

An alias maps a local part to one or more **targets**. A target is a
local mailbox (delivery), several (a distribution list), or an address on
another host (a forward). Aliases resolve recursively — an alias may
point at another alias or at a forwarding mailbox — with loop and depth
protection.

```yaml
name: example.com
users:
  - email: mario@example.com
    maildir: /var/mail/example.com/mario

aliases:
  info: mario@example.com                        # one mailbox
  sales: [mario@example.com, lucia@example.com]  # distribution list
  webmaster: someone@gmail.com                   # external target = forward
```

`info@example.com` and `sales@example.com` need no mailbox of their own.
A target with no `@` is taken to be a local part in the same domain.

### Catch-all

`catch_all` receives every address in the domain that matches neither a
mailbox nor an alias. Leave it unset to reject unknown addresses with
`550`.

```yaml
catch_all: mario@example.com
```

**Forward an entire domain.** A domain with *no* mailboxes and a
catch-all pointing at an external address forwards everything it
receives — the "one Gmail for a whole domain" case:

```yaml
# /etc/verta/domains/studenti.scuola.it.yaml
name: studenti.scuola.it
catch_all: classe3b@gmail.com
```

### Mailbox forwarding

`forward_to` on a mailbox sends a copy of every delivered message
onward. A local copy is kept by default; `keep_local: false` makes it
forward-only.

```yaml
users:
  - email: mario@example.com
    maildir: /var/mail/example.com/mario
    forward_to: [backup@gmail.com]
    keep_local: true      # default; false = do not store, forward only
```

### Filters

Per-mailbox delivery rules, evaluated top to bottom. Every condition set
on a rule must match (they are ANDed); actions accumulate across matching
rules up to the first rule with `stop: true`.

```yaml
users:
  - email: mario@example.com
    maildir: /var/mail/example.com/mario
    filters:
      - from: "newsletter@"        # sender substring
        folder: Newsletters        # file into this folder
        stop: true
      - subject: "[URGENT]"
        flagged: true              # mark important
      - to: sales@example.com      # matches To or Cc
        folder: Sales
      - header: "X-Mailer: sendgrid"
        folder: Bulk
      - larger_than: 5242880       # bytes
        folder: Big
      - from: spam@spammer.tld
        discard: true              # accept on the wire, store nothing
```

| Condition | Matches (case-insensitive) |
|---|---|
| `from` | substring of the From header |
| `to` | substring of To **or** Cc |
| `subject` | substring of Subject |
| `header` | `"Name: value"` — header present, value contains the substring |
| `larger_than` | message strictly larger than N bytes |

| Action | Effect |
|---|---|
| `folder` | deliver into this mailbox folder (created on demand) |
| `junk` | deliver into the Spam folder |
| `seen` | mark read on arrival |
| `flagged` | mark flagged / important |
| `forward_to` | send a copy to an address |
| `discard` | accept but store nothing (no bounce) |
| `stop` | stop evaluating further rules |

A spam verdict from the [antispam pipeline](#spam-filtering) always wins
over a `folder` rule (the message goes to Spam).

### Forwarding and SPF (SRS)

Any forward — an external alias, a `forward_to`, an external catch-all or
a filter's `forward_to` — leaves through the [outbound queue](#outbound-queue)
with its envelope sender rewritten by **SRS** (Sender Rewriting Scheme):

```
news@brand.com  ->  SRS0=hash=tt=brand.com=news@<forwarding-domain>
```

so the destination evaluates SPF against a domain verta is authorised to
send for, and the forward is not rejected as a spoof. A bounce returns to
that address, is verified (HMAC + timestamp) and relayed to the original
sender — never an open backscatter relay.

SRS needs a stable secret, in the **main** configuration:

```yaml
# /etc/verta/config.yaml
forwarding:
  srs_secret: "…"   # verta --init generates one; or: openssl rand -hex 32
```

Keep it stable (a bounce may return weeks later) and identical across a
cluster. An empty secret disables SRS: forwards keep the original
envelope sender and may be rejected downstream.

For a forward to be accepted, **the forwarding domain's SPF must list
verta's IP**, e.g. for `studenti.scuola.it`:

```
studenti.scuola.it.  IN MX  10 mail.example.com.
studenti.scuola.it.  IN TXT "v=spf1 ip4:203.0.113.10 -all"
```

DKIM-signed mail forwards with its signature intact (verta never alters
the body); unsigned mail from a strict-DMARC sender may still be filtered
downstream — a limitation of any forwarder, not of verta.

---

## Disk quotas

A disk limit can be set on a **whole domain** — all its mailboxes share
the space — and on a **single mailbox**. Both are enforced together: a
message is accepted only if it fits the mailbox's own quota *and* the
domain's shared allowance.

```yaml
# /etc/verta/domains/example.com.yaml
name: example.com
quota: 10G                       # all mailboxes together share 10 GB

users:
  - email: admin@example.com
    maildir: /var/mail/example.com/admin
    quota: 2G                    # this mailbox: at most 2 GB
  - email: info@example.com
    maildir: /var/mail/example.com/info
    # no quota: limited only by the domain's shared 10 GB
```

Sizes are binary (`1G` = 1024 MB); `500M`, `2000M`, `10G`, or a plain
byte count all work. An empty or absent quota is unlimited.

When a message would overflow either limit it is **deferred with
`452 4.2.2 over quota`, never dropped**: the sending server keeps
retrying and only bounces on its own timeout, so mail is never silently
lost while a mailbox is full. Usage is measured from the Maildir on disk
(all folders) and cached briefly, so an expunge frees space within about
a minute.

Quotas are read live from the domain files, so `verta reload` applies a
new limit without a restart.

Clients see the quota too: verta implements the **IMAP QUOTA extension
(RFC 2087)**, so Thunderbird and others show a usage bar and how much
space is left. The reported limit is the mailbox's own quota, or the
domain's shared one when the mailbox has none; setting a quota from a
client is refused (quotas are managed in the configuration).

---

## Account settings

Everything here is set per account, on a `users` entry or, for the bound
account of a `system_user` domain, in its `storage` block, with the same
keys. `verta --explain <address>` shows what is in effect for one
address.

### App passwords

One password per device or program, each revocable without touching the
others, optionally limited to some protocols and to a last day:

```yaml
users:
  - email: mario@example.com
    maildir: /var/mail/example.com/mario
    password_hash: "$argon2id$..."      # the main password
    app_passwords:
      - name: phone
        password_hash: "$argon2id$..."
        protocols: [imap, smtp]          # smtp, imap, pop3; omit for all
        expires: 2027-06-30              # last day it works; omit for never
      - name: wordpress
        password_hash: "$argon2id$..."
        protocols: [smtp]
```

A stolen phone means deleting one entry and `verta reload`; the PC keeps
working. A login with an app password is logged as `auth_app_password`
with its `credential` name, so `auth_new_network` alerts can be traced
to a device. The right password used outside its protocols or after its
last day is refused and logged as `auth_refused` with the reason; it
does not count towards the brute-force lockout.

### Suspending an account

```yaml
    disabled: true
```

No login (SMTP, IMAP, POP3) and no sending, while mail keeps arriving:
the action to take when `outbound_anomaly` points at an account. The
password is still checked first, so a suspended account cannot be told
apart from a wrong password by someone who does not know it. Sessions
already open finish normally; new ones are refused.

### Out-of-office replies

```yaml
    vacation:
      from: 2026-12-22          # first day; omit to start now
      until: 2027-01-06         # last day; omit to run until removed
      subject: "Fuori ufficio"  # omit for "Auto: <original subject>"
      days: 7                   # one reply per sender per week (default)
      body: |
        Sono fuori ufficio fino al 6 gennaio.
        Per urgenze scrivete a info@example.com.
```

The rules of RFC 3834, which keep an auto-reply from becoming
backscatter or a loop between two robots:

- one reply per sender every `days`, remembered across restarts
  (`/var/lib/verta/vacation.json`); a new absence answers everyone again;
- never to a bounce, `MAILER-DAEMON`, `owner-`/`-request` list
  addresses or `noreply` senders;
- never to mail that is itself automatic (`Auto-Submitted`), comes from
  a list (`List-Id`, `Precedence: bulk`) or was filed as spam;
- only when the mailbox, the alias the mail came through, or one of its
  `send_as` addresses is in `To` or `Cc`, so Bcc'd and list mail stay
  quiet.

The reply goes out from the mailbox with an empty envelope sender,
`Auto-Submitted: auto-replied` and `In-Reply-To`, signed with the
domain's DKIM key. Each one is logged as `vacation_reply`.

### Subaddresses

`mario+orders@example.com` reaches `mario@example.com`. An address that
exists exactly (a mailbox or alias containing `+`) still wins, and
aliases work too (`sales+eu@`). With `plus_folders: true` the message
is filed into the folder named after the tag when that folder already
exists; a folder is never created from an address, which a stranger
chooses.

```yaml
smtp:
  recipient_delimiter: "+"      # config.yaml; "" turns subaddressing off
```

### Automatic cleanup

```yaml
# domain file: every mailbox of the domain
retention:
  Spam: 30d
  Trash: 30d

# on one mailbox: overrides per folder; "off" keeps a folder
users:
  - email: mario@example.com
    retention: { Trash: 7d, Spam: off }
```

Checked hourly. The age counts from when a message arrived in the
folder (the later of its modification and change times), so mail
deleted today stays in Trash for the whole period even if it is years
old. Each purge is logged as `retention_purge` with the folder, the
count and the bytes freed.

### Internal-only lists

```yaml
# domain file
aliases:
  staff: [mario, lucia, anna]
internal_only: [staff]
```

`staff@` accepts mail only from the authenticated users of its own
domain, on the submission ports. From port 25 it answers `550`, whatever
the sender claims to be, so a distribution list cannot become a way for
spam to reach everyone. Refusals are logged as `internal_only`.

### Shared mailboxes

```yaml
users:
  - email: info@example.com
    maildir: /var/mail/example.com/info
    share:
      read_write: [mario, lucia@example.com]
      read_only: [stagista]
```

Mario and Lucia see the mailbox in their IMAP client under `Shared`:
`Shared.info` is its INBOX, `Shared.info.Sent` its Sent folder. A
read-write member can read, flag, delete, file and append; a read-only
member can only read (even `\Seen` stays untouched). `info@` needs no
password of its own. Opening a shared mailbox is logged as
`shared_open`. The rights are the IMAP ACL ones (RFC 4314): `MYRIGHTS`,
`GETACL` and `LISTRIGHTS` report them, `SETACL` and `DELETEACL` are
refused, because who reads whose mail is decided in the domain file,
where it is reviewed. Flags are shared by everyone who opens the
mailbox.

---

## TLS certificates

Certificates are **wildcards issued on the configured domain**, in the
standard Let's Encrypt layout. There is never a per-subdomain
directory:

```
mail.example.com        →  /etc/letsencrypt/live/example.com/
mail.studenti.ente.it   →  /etc/letsencrypt/live/studenti.ente.it/
```

```yaml
tls:
  cert_root: /etc/letsencrypt/live
  min_version: "1.2"        # or "1.3"; SSLv3/1.0/1.1 are never offered
  expiry_warn_days: 14
```

The "base domain" is exactly the domain declared in `domains/` — no
heuristics that would get `studenti.ente.it` wrong. SNI resolves the
client-sent name to the longest configured domain suffix, so with both
`ente.it` and `studenti.ente.it` hosted, the more specific one wins.

Renewed certificates are picked up on `verta reload` and
automatically every 12 hours. A missing certificate is a warning, not
a crash: the domains whose certificates load keep working. The
protocols that carry credentials — submission, IMAP, POP3 and the API
— refuse to start without one.

If verta starts before the certificate is in place — a common order
on a first install — those listeners are skipped, and **`verta reload`
brings them up as soon as the certificate is present**, no restart
needed. `verta --status` reports the listeners actually bound, so you
can see exactly which ones came up.

---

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

---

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

---

## IMAP and POP3

```yaml
listeners:
  imap:
    address: ":143"         # STARTTLS
  imaps:
    address: ":993"         # implicit TLS
  pop3:
    address: ":110"         # STLS
  pop3s:
    address: ":995"         # implicit TLS
```

IMAP4rev1 (RFC 3501) with `IDLE` (RFC 2177) and `MOVE` (RFC 6851):
`SELECT`, `EXAMINE`, `FETCH`, `STORE`, `SEARCH`, `COPY`, `MOVE`,
`EXPUNGE`, `APPEND`, `UID`, `LIST`, `STATUS`, `CREATE`, `DELETE`.
Flags (`\Seen`, `\Answered`, `\Flagged`, `\Deleted`, `\Draft`) are
stored the standard Maildir way, in the file name.

POP3 (RFC 1939): `USER`, `PASS`, `STAT`, `LIST`, `UIDL`, `RETR`,
`DELE`, `TOP`, `RSET`, `QUIT`.

UIDs are stable across sessions and never reused, persisted per
mailbox. If that state is ever lost, `UIDVALIDITY` changes so clients
resynchronise instead of silently mapping stale UIDs onto different
messages.

Folders follow Maildir++: `INBOX` is the mailbox root, everything else
is a `.`-prefixed subdirectory (`.Sent`, `.Drafts`, `.Trash`,
`.Spam`). The standard folders are created on first login and tagged
with their RFC 6154 special-use attributes (`\Sent`, `\Drafts`,
`\Trash`, `\Junk` on Spam), so a client maps its own Sent/Drafts/
Trash/Junk to them with no configuration. `\Junk` is the Spam folder,
so the user's junk and the server's spam quarantine are one place.

Folder names never leave the account: names with `/`, `\` or `..` are
refused, and `SELECT` or `APPEND` on a folder that does not exist
answers `NO` instead of creating it. The `ACL` extension and the
`Shared` namespace are described under
[Shared mailboxes](#shared-mailboxes).

---

## Outbound queue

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

### Pacing

`queue.throttle` holds messages toward a destination and releases them
at a maximum rate — the opposite of the [rate-limit rules](#custom-rules),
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
the limit **independently to each [egress IP](#outbound-ip-rotation)** —
useful with rotation, so every IP keeps its own steady rate toward a
picky destination.

A held message keeps its place and its attempt count — it is a delay,
not a failure. The scheduler wakes as soon as the next message is due,
so a `5s` spacing is honoured to the second, not rounded to the retry
interval. Pacing can also be set **per domain and per mailbox** — see
below.

---

## SPF, DKIM and DMARC

### Inbound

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

### Outbound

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

---

## Spam filtering

```yaml
antispam:
  enabled: true
  bayes_file: /var/lib/verta/bayes
  tag_score: 5              # stamp X-Spam-Status: Yes
  quarantine_score: 10      # deliver into .Spam
  reject_score: 20          # refuse at DATA with 550
  reject_executables: true
```

The thresholds must escalate (`tag ≤ quarantine ≤ reject`); any other
order is refused at load time, because it would silently invert the
operator's intent.

A **Bayesian classifier** trained on your own corpus, combined with
heuristics over headers, links and attachments: missing `Message-ID`
or `Date`, display-name spoofing (`"servizio@banca.it" <thief@evil>`),
all-caps subjects, raw-IP links, spaced-out text.

The classifier stays silent until it has seen at least 20 ham and 20
spam messages — an untrained filter guessing from a handful of
examples is worse than no filter at all. Probabilities are combined in
log space, so a long message cannot underflow to a nonsensical score,
and ham evidence is weighted double, because a false positive costs
the user far more than a false negative.

**Authenticated mail is credited.** A message that passes DMARC (or is
at least DKIM- or SPF-authenticated) comes from an accountable domain —
if it turns out to be spam, you block the domain — so its score is
discounted (`DMARC_PASS`, shown in `X-Spam-Status`). Ordinary heuristic
noise, like a forwarded newsletter with many links, one on a URI
blacklist, no longer bounces legitimate authenticated mail. A blatantly
spammy message that happens to be authenticated still scores over the
threshold and is caught.

Executable attachments (`.exe`, `.scr`, `.js`, `.vbs`, …) are refused
outright whatever the score, and a double extension —
`fattura.pdf.exe`, which a client hiding known extensions shows as
`fattura.pdf` — is flagged as the disguise it is.

---

## Antivirus

```yaml
antivirus:
  enabled: true
  socket: /var/run/clamav/clamd.ctl     # or host:port
  timeout_seconds: 30
  reject_on_error: false                # true: defer when clamd is down
```

ClamAV over its socket using `INSTREAM`: no temporary file is written
and clamd needs no access to the queue. A confirmed virus is **never
delivered**, not even quarantined.

---

## Blacklists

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

---

## Rate limiting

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

### Custom rules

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

---

## Outbound IP rotation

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
[SRS](#aliases-forwarding-and-filters), so the SPF that matters at the
destination is the forwarding domain's — list these IPs there too.

Changing the pool takes effect on restart.

---

## Per-domain and per-mailbox outbound policy

Everything above — the source IP, the sending rate, and the pacing — can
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
  [egress pool](#outbound-ip-rotation) (it must be one of
  `egress.addresses`). A mailbox pin wins over its domain's; without
  either, the global egress strategy applies.
- **`rate`** caps the sender's outbound volume (per hour). It compiles
  into the same engine as the [rate-limit rules](#custom-rules), as an
  outbound cap keyed on the sender domain or mailbox.
- **`throttle`** paces that sender's delivery toward destinations, with
  the same fields as the global [pacing](#pacing). The per-sender pace is
  independent of, and combines with, any global `per_ip` pace — a
  delivery waits for whichever bucket is emptier.

This is what lets one server host many tenants with separate outbound
identities: give each domain (or a heavy mailbox) its own IP, its own
sending ceiling, and its own cadence toward the big receivers.

---

## Reputation and warm-up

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

---

## Administrative API

```yaml
api:
  enabled: true
  address: ":8443"
  keys:
    - "0123456789abcdef0123456789abcdef0123456789abcdef"
```

HTTPS with **static API keys only** — no JWT, no sessions, no refresh
flow. Enabling the API without keys is a startup error, and the
listener does not start without a certificate.

```
GET  /health              liveness, the only unauthenticated endpoint
GET  /api/v1/status       version, uptime, domain/user counts, queue depth
GET  /api/v1/domains      hosted domains
GET  /api/v1/users        mailboxes (never any password material)
GET  /api/v1/reputation   sender scores, worst first
POST /api/v1/reload       re-read the configuration
```

With `api.allow_writes: true` the API also changes accounts:

```
POST   /api/v1/users                          {"email", "password"?, "quota"?}
DELETE /api/v1/users/{email}                  the mail on disk is kept
PUT    /api/v1/users/{email}/password         {"password"?}
POST   /api/v1/users/{email}/disable
POST   /api/v1/users/{email}/enable
PUT    /api/v1/users/{email}/vacation         {"from", "until", "subject", "body", "days"}
DELETE /api/v1/users/{email}/vacation
POST   /api/v1/users/{email}/app-passwords    {"name", "protocols"?, "expires"?}
DELETE /api/v1/users/{email}/app-passwords/{name}
```

```sh
curl -X POST -H "Authorization: Bearer $KEY" \
  -d '{"name":"phone","protocols":["imap","smtp"]}' \
  https://mail.example.com:8443/api/v1/users/mario@example.com/app-passwords
```

Writes are off by default, so a leaked key can only read until they are
turned on. Passwords are hashed by verta; when none is given (a new
account, a password reset, every app password) a strong one is
generated and returned once in the response, never stored or logged in
clear. Each change edits the domain file as a YAML tree, so comments
and order survive (indentation becomes two spaces); it is checked with
the whole configuration before anything is written, so a change can
never take a domain offline or break the next reload (`422` with the
reason); then the file is replaced atomically, keeping its owner and
permissions, and the daemon reloads. Every change is logged as
`account_change` with the action, the account and the `key_id`.

```sh
curl -H "Authorization: Bearer $KEY" https://mail.example.com:8443/api/v1/status
```

`X-API-Key` is accepted as an alternative header. Keys are compared in
constant time, and authentication attempts are rate limited per source
IP so the API cannot be used as a key-guessing oracle. Generate keys
with `openssl rand -hex 32`.

---

## Running in a container

```yaml
container:
  enabled: true
  type: lxd
  public_ip: "203.0.113.10"
  internal_ip: "10.1.0.20"
```

From the outside, a containerized verta is indistinguishable from one
installed on the metal. The SMTP banner, the EHLO name, the trace
headers and even the Maildir file names carry `server.hostname` and
`public_ip` — never the container's own name, never an address from
the internal bridge:

```
220 mail.example.com ESMTP Verta          correct
220 container01.lxd ESMTP Verta           never
```

A source address on the internal network — a webmail submitting
through verta is the common case — is recorded in outgoing trace
headers as the public IP, so relayed mail never carries your private
topology. Public sender addresses are preserved: the real origin of
inbound mail stays traceable.

Storage works with an internal Maildir, an LXD bind mount or a ZFS
dataset; point the mailbox paths wherever the volume is mounted.

IMAP UIDs are assigned under a per-folder file lock
(`verta-uidlist.lock`, flock on Linux), so concurrent sessions on one
mailbox, or another process sharing the storage, never hand out the
same UID twice. That makes one folder safe to share; it does not make
two verta instances interchangeable (queue and limits are per
instance).

Verify the whole thing with `verta --container-check`.

**Close port 25 to the other containers.** On a host shared with
websites, let only the mail container reach port 25 outside the host,
so nothing can send mail around verta. See
[docs/container-smtp-egress.md](docs/container-smtp-egress.md).

**Backups are not verta's job.** Snapshot the mail storage, the queue
and the DKIM keys with LXD or ZFS snapshots, and keep a copy of
`/etc/verta`.

---

## Logging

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

### Following one message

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

### Alerts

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

### Administration audit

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

### Copy to a remote collector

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

### Daily report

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

### Rotation and retention

`verta --init` installs `/etc/logrotate.d/verta`: daily rotation,
compressed, **kept 90 days, then deleted**. The logs are personal data
(mail addresses, client IPs): keep them only as long as you need them,
state the period in your privacy notice, and change `rotate` to change
it. `--init` never overwrites the file once it exists; `--purge` removes
it. logrotate sends `SIGHUP`, which reopens the files.

---

## Status

`verta --status` asks the running daemon what it is doing:

```
verta v0.7.0  mail.example.com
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

---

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

---

## Command reference

The service verbs are bare words; every other action is a `--flag`, so
a diagnostic or a one-shot task can never be taken for a service
command.

```
Service (bare):
  verta start [--config p]      run in the foreground (what systemd does)
  verta stop                    signal the running daemon to shut down
  verta reload                  reload config, domains and certificates
  verta restart                 stop the running daemon, then start again

Setup (--flags):
  verta --init                    install the binary, create the layout
  verta --purge [--yes]           remove config, domains, logs and state

Everything else (--flags):
  verta --status [--json]         query the running daemon
  verta --check-config            validate and summarise, then exit
  verta --hash-password           read a password, print an argon2id hash
  verta --generate-password       make a strong password, print it and its hash
  verta --explain <address> [--json]
                                  what verta does with an address
  verta --test-filter <address> [--from s] [--json] < message.eml
                                  run a message through the filters, no delivery
  verta --generate-dkim <domain>  create a signing key, print the DNS record
  verta --audit                   inspect the local config, no network
  verta --security-check [--host a] probe the live deployment
  verta --container-check         verify a containerized deployment
  verta --report [--since 24h] [--quiet] [--json]
                                  summarize the logs
  verta --version                 print version and exit
```

Getting the dash convention wrong is reported with a hint: `verta init`
tells you to use `--init`, and `verta --start` tells you to drop the
dashes.

---

## DNS records

```dns
; MX — mail for the domain arrives here
example.com.                    IN MX    10 mail.example.com.
mail.example.com.               IN A     203.0.113.10

; SPF — who may send as this domain
example.com.                    IN TXT   "v=spf1 mx -all"

; DKIM — printed by: verta --generate-dkim example.com
default._domainkey.example.com. IN TXT   "v=DKIM1; k=rsa; p=MIIBIjANBg..."

; DMARC — what receivers should do when the above fail
_dmarc.example.com.             IN TXT   "v=DMARC1; p=quarantine; rua=mailto:postmaster@example.com"
```

The PTR record of the public IP must resolve to `server.hostname`, and
that name must resolve back to the same address. Large receivers check
this before accepting anything; `verta --security-check` verifies it.

---

## Building

Go 1.26 or newer.

```sh
make            # bin/verta          (linux/amd64, static)
make release    # + bin/verta-arm64  (linux/arm64, static)
make test       # go test ./... -race
make install    # install binary, config skeleton and unit
```

Releases are built by CI from a tag, after the full suite passes, and
published with the systemd unit, a sample configuration and
`SHA256SUMS`.

---

## Project status

Feature-complete against the original specification: SMTP with
structural anti-relay, authenticated submission, IMAP and POP3,
SPF/DKIM/DMARC, spam and virus filtering, blacklists, rate limiting,
reputation with warm-up, the administrative API, container identity
and the diagnostic commands. Recipient routing adds aliases,
distribution lists, catch-all, forwarding with SRS, and per-mailbox
delivery filters. Accounts have app passwords, suspension, out-of-office
replies, subaddresses, folder retention, internal-only lists and shared
mailboxes, and can be changed through the API.

Deliberately not implemented yet: Prometheus metrics, ARC (RFC 8617),
OAuth2, and Linux user authentication via PAM.

## License

See [LICENSE](LICENSE).
