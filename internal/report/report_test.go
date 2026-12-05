package report

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

func line(t time.Time, rest string) string {
	return `{"time":"` + t.Format(time.RFC3339Nano) + `",` + rest + "}\n"
}

func fixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	h := func(d time.Duration) time.Time { return now.Add(-d) }

	service := line(h(30*time.Hour), `"level":"INFO","msg":"old","event":"message_in"`) + // outside the window
		line(h(5*time.Hour), `"level":"INFO","msg":"message accepted","event":"message_in"`) +
		line(h(5*time.Hour), `"level":"INFO","msg":"message accepted","event":"message_submitted"`) +
		line(h(4*time.Hour), `"level":"WARN","msg":"authentication failed","event":"auth_failed","ip":"198.51.100.9"`) +
		line(h(4*time.Hour), `"level":"WARN","msg":"authentication failed","event":"auth_failed","ip":"198.51.100.9"`) +
		line(h(4*time.Hour), `"level":"WARN","msg":"account locked","event":"auth_locked","user":"a@example.com","ip":"198.51.100.9","protocol":"imap"`) +
		line(h(3*time.Hour), `"level":"WARN","msg":"login from a new network","event":"auth_new_network","user":"a@example.com","ip":"203.0.113.4","protocol":"smtp","network":"203.0.113.0/24"`) +
		line(h(2*time.Hour), `"level":"WARN","msg":"outbound volume anomaly","event":"outbound_anomaly","subject":"user:a@example.com","last_hour":120,"usual_per_hour":3.5`) +
		line(h(2*time.Hour), `"level":"INFO","msg":"api call","event":"api_call","key_id":"1a2b3c4d","path":"/api/v1/status"`) +
		line(h(1*time.Hour), `"level":"INFO","msg":"configuration reloaded","event":"config_reload","source":"signal","changed":["/etc/verta/domains/example.com.yaml"],"added":null,"removed":null`) +
		line(h(1*time.Hour), `"level":"ERROR","msg":"queue update failed","error":"disk full"`) +
		"not json at all\n"
	os.WriteFile(filepath.Join(dir, "verta.log"), []byte(service), 0o600)

	// A rotated, compressed delivery log is read too.
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(line(h(10*time.Hour), `"level":"INFO","msg":"message delivered","event":"message_out","from":"shop@example.com","rcpt":"x@example.org"`)))
	zw.Close()
	os.WriteFile(filepath.Join(dir, "delivery.log.2.gz"), gz.Bytes(), 0o600)

	delivery := line(h(3*time.Hour), `"level":"INFO","msg":"message delivered","event":"message_out","from":"shop@example.com","rcpt":"y@example.org"`) +
		line(h(3*time.Hour), `"level":"INFO","msg":"delivery deferred","event":"defer","from":"shop@example.com","rcpt":"z@example.net","error":"connection refused"`) +
		line(h(2*time.Hour), `"level":"WARN","msg":"delivery failed permanently","event":"bounce","from":"a@example.com","rcpt":"nobody@example.net","reply_code":550,"reply":"5.1.1 user unknown"`)
	os.WriteFile(filepath.Join(dir, "delivery.log"), []byte(delivery), 0o600)
	return dir
}

func TestBuild(t *testing.T) {
	r, err := Build(fixture(t), now.Add(-24*time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	if r.Received != 1 || r.Submitted != 1 {
		t.Errorf("received/submitted = %d/%d (the 30h-old line must be outside)", r.Received, r.Submitted)
	}
	if r.Delivered != 2 || r.Deferred != 1 || r.Bounced != 1 {
		t.Errorf("outbound = %d/%d/%d", r.Delivered, r.Deferred, r.Bounced)
	}
	if len(r.Senders) != 2 || r.Senders[0].From != "shop@example.com" || r.Senders[0].Delivered != 2 {
		t.Errorf("senders = %+v", r.Senders)
	}
	if len(r.Refusals) != 1 || r.Refusals[0].Domain != "example.net" || r.Refusals[0].N != 2 {
		t.Errorf("refusals = %+v", r.Refusals)
	}
	if r.AuthFailed != 2 || len(r.AuthFailedIPs) != 1 || r.AuthFailedIPs[0].N != 2 {
		t.Errorf("auth failures = %d %+v", r.AuthFailed, r.AuthFailedIPs)
	}
	if len(r.Locked) != 1 || len(r.NewNetworks) != 1 || len(r.Anomalies) != 1 || len(r.Reloads) != 1 {
		t.Errorf("events: locked %d, new networks %d, anomalies %d, reloads %d",
			len(r.Locked), len(r.NewNetworks), len(r.Anomalies), len(r.Reloads))
	}
	if len(r.APICalls) != 1 || r.APICalls[0].Key != "1a2b3c4d" {
		t.Errorf("api calls = %+v", r.APICalls)
	}
	if !r.Attention() {
		t.Error("anomalies and errors need attention")
	}
}

func TestPrint(t *testing.T) {
	r, err := Build(fixture(t), now.Add(-24*time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	r.Print(&out, "mail.example.com")
	s := out.String()
	for _, want := range []string{
		"NEEDS ATTENTION",
		"user:a@example.com sent 120 in an hour (usual 3.5/h)",
		"a@example.com from 203.0.113.4 via smtp",
		"1 x queue update failed",
		"delivered 2   deferred 1   bounced 1",
		"example.net",
		"last: 550 5.1.1 user unknown",
		"api key 1a2b3c4d: 1 calls",
		"via signal: changed: example.com.yaml",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("report misses %q:\n%s", want, s)
		}
	}
}

func TestQuietWindow(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "verta.log"),
		[]byte(line(now.Add(-time.Hour), `"level":"INFO","msg":"ready"`)), 0o600)
	r, err := Build(dir, now.Add(-24*time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	r.Print(&out, "mail.example.com")
	if r.Attention() || !strings.Contains(out.String(), "Nothing needs attention.") {
		t.Errorf("a quiet day should say so:\n%s", out.String())
	}
}

func TestNoLogs(t *testing.T) {
	if _, err := Build(t.TempDir(), now.Add(-time.Hour), now); err == nil {
		t.Error("an empty directory should be an error, not an empty report")
	}
}
