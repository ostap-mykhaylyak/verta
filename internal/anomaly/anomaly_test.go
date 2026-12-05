package anomaly

import (
	"bytes"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTest(t *testing.T, cfg Config, path string) (*Detector, *bytes.Buffer, *time.Time) {
	t.Helper()
	var buf bytes.Buffer
	d, err := Open(path, cfg, slog.New(slog.NewJSONHandler(&buf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	d.now = func() time.Time { return now }
	return d, &buf, &now
}

func events(buf *bytes.Buffer, name string) int {
	return strings.Count(buf.String(), `"event":"`+name+`"`)
}

// A new account crossing the floor alerts once, then stays quiet for
// the cooldown even as it keeps sending.
func TestVolumeFloorAndCooldown(t *testing.T) {
	d, buf, _ := newTest(t, Config{MinPerHour: 50, Factor: 5}, "")
	for i := 0; i < 49; i++ {
		d.Sent("a@x.it", "", 1)
	}
	if events(buf, "outbound_anomaly") != 0 {
		t.Fatal("49 messages are under the floor")
	}
	for i := 0; i < 100; i++ {
		d.Sent("a@x.it", "", 1)
	}
	if n := events(buf, "outbound_anomaly"); n != 1 {
		t.Fatalf("want exactly one alert within the cooldown, got %d\n%s", n, buf)
	}
}

// An account that always sends 200 an hour learns that baseline and
// stops alerting; a tenfold jump alerts again.
func TestVolumeLearnsBaseline(t *testing.T) {
	d, buf, now := newTest(t, Config{MinPerHour: 50, Factor: 5}, "")
	// Three days at a steady 200/hour: about 17 per 5-minute slot.
	for slot := 0; slot < 3*288; slot++ {
		for i := 0; i < 17; i++ {
			d.Sent("shop@x.it", "", 1)
		}
		*now = now.Add(slotLen)
	}
	buf.Reset()
	for slot := 0; slot < 24; slot++ { // two more ordinary hours
		for i := 0; i < 17; i++ {
			d.Sent("shop@x.it", "", 1)
		}
		*now = now.Add(slotLen)
	}
	if n := events(buf, "outbound_anomaly"); n != 0 {
		t.Fatalf("steady volume must not alert once learned, got %d\n%s", n, buf)
	}
	for i := 0; i < 2000; i++ {
		d.Sent("shop@x.it", "", 1)
	}
	if n := events(buf, "outbound_anomaly"); n != 1 {
		t.Fatalf("a tenfold jump should alert, got %d", n)
	}
}

// The domain is judged on its own, summing every mailbox.
func TestVolumePerDomain(t *testing.T) {
	d, buf, _ := newTest(t, Config{MinPerHour: 50, Factor: 5}, "")
	for i := 0; i < 60; i++ {
		d.Sent("user"+string(rune('a'+i%26))+"@x.it", "x.it", 1)
	}
	if !strings.Contains(buf.String(), `"subject":"domain:x.it"`) {
		t.Errorf("domain-wide volume should alert:\n%s", buf)
	}
}

func TestNewNetwork(t *testing.T) {
	d, buf, _ := newTest(t, Config{NewNetwork: true}, "")
	d.Login("a@x.it", "203.0.113.7", "imap")  // first ever: learn only
	d.Login("a@x.it", "203.0.113.99", "imap") // same /24
	if n := events(buf, "auth_new_network"); n != 0 {
		t.Fatalf("first login and same /24 must be quiet, got %d", n)
	}
	d.Login("a@x.it", "198.51.100.4", "smtp")
	if n := events(buf, "auth_new_network"); n != 1 {
		t.Fatalf("a new /24 should alert once, got %d", n)
	}
	d.Login("a@x.it", "198.51.100.5", "smtp")
	d.Login("a@x.it", "10.0.1.2", "imap") // internal webmail
	d.Login("a@x.it", "127.0.0.1", "imap")
	if n := events(buf, "auth_new_network"); n != 1 {
		t.Fatalf("learned and private networks must be quiet, got %d", n)
	}
}

func TestNewNetworkIPv6Prefix(t *testing.T) {
	d, buf, _ := newTest(t, Config{NewNetwork: true}, "")
	d.Login("a@x.it", "2001:db8:1:2::1", "imap")
	d.Login("a@x.it", "2001:db8:1:ffff::9", "imap") // same /48
	if events(buf, "auth_new_network") != 0 {
		t.Fatal("same /48 must be quiet")
	}
}

// Baselines and known networks survive a restart.
func TestPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.json")
	d, _, _ := newTest(t, Config{NewNetwork: true, MinPerHour: 50, Factor: 5}, path)
	d.Login("a@x.it", "203.0.113.7", "imap")
	d.Sent("a@x.it", "x.it", 1)
	if err := d.Save(); err != nil {
		t.Fatal(err)
	}

	d2, buf, _ := newTest(t, Config{NewNetwork: true}, path)
	d2.Login("a@x.it", "198.51.100.4", "imap")
	if events(buf, "auth_new_network") != 1 {
		t.Fatal("after a restart the known network should still be known, and a new one alert")
	}
	if d2.st.Counters["user:a@x.it"] == nil {
		t.Error("counters not restored")
	}
}

func TestForgetsOldestNetwork(t *testing.T) {
	d, _, now := newTest(t, Config{}, "")
	for i := 0; i < maxNetworks+5; i++ {
		d.Login("a@x.it", "198.51."+itoa(i)+".1", "imap")
		*now = now.Add(time.Minute)
	}
	known := d.st.Networks["a@x.it"]
	if len(known) != maxNetworks {
		t.Fatalf("want %d networks, got %d", maxNetworks, len(known))
	}
	if _, ok := known["198.51.0.0/24"]; ok {
		t.Error("the oldest network should be forgotten first")
	}
}

func itoa(i int) string {
	if i < 10 {
		return string(rune('0' + i))
	}
	return itoa(i/10) + string(rune('0'+i%10))
}

// One message to sixty recipients is sixty outgoing deliveries: the
// typical shape of a spam run from a stolen account.
func TestVolumeCountsEnvelopes(t *testing.T) {
	d, buf, _ := newTest(t, Config{MinPerHour: 50, Factor: 5}, "")
	d.Sent("a@x.it", "", 60)
	if events(buf, "outbound_anomaly") != 1 {
		t.Fatalf("a single 60-recipient message should alert:\n%s", buf)
	}
	d.Sent("b@x.it", "", 0) // local-only message: nothing outbound
	if strings.Contains(buf.String(), "user:b@x.it") {
		t.Error("a message with no remote recipient must not count")
	}
}
