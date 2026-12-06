# Domains and mailboxes

[← Documentation](README.md)

One file per domain. **The file name is the domain**: verta refuses a
file whose `name` key disagrees with it, so a typo cannot silently
create a domain nobody meant to host.

## Virtual mailboxes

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

## System-user mailboxes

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

## Passwords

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
