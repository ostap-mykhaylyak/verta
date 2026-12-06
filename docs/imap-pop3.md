# IMAP and POP3

[← Documentation](README.md)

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
[Shared mailboxes](accounts.md#shared-mailboxes).
