# Command reference

[← Documentation](README.md)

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
