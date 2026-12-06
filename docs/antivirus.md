# Antivirus

[← Documentation](README.md)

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
