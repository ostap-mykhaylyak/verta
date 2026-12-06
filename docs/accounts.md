# Account settings

[← Documentation](README.md)

Everything here is set per account, on a `users` entry or, for the bound
account of a `system_user` domain, in its `storage` block, with the same
keys. `verta --explain <address>` shows what is in effect for one
address.

## App passwords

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

## Suspending an account

```yaml
    disabled: true
```

No login (SMTP, IMAP, POP3) and no sending, while mail keeps arriving:
the action to take when `outbound_anomaly` points at an account. The
password is still checked first, so a suspended account cannot be told
apart from a wrong password by someone who does not know it. Sessions
already open finish normally; new ones are refused.

## Out-of-office replies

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

## Subaddresses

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

## Automatic cleanup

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

## Internal-only lists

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

## Shared mailboxes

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
