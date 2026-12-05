package logging

import (
	"bufio"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestParseForward(t *testing.T) {
	for _, ok := range []string{"udp://192.0.2.5:514", "tcp://logs.example.org:514", "tls://[2001:db8::5]:6514"} {
		if _, _, err := ParseForward(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"192.0.2.5:514", "http://x:1", "udp://x", "tcp://x:514/path"} {
		if _, _, err := ParseForward(bad); err == nil {
			t.Errorf("%s should be refused", bad)
		}
	}
}

func TestForwardUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	dir := t.TempDir()
	logs, err := Open(dir, Options{Forward: "udp://" + pc.LocalAddr().String(), Hostname: "mail.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	logs.Delivery.Warn("delivery failed permanently", "event", "bounce", "rcpt", "x@example.org")

	pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 4096)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	logs.Close()
	got := string(buf[:n])
	// <20> = facility mail (2) * 8 + warning (4).
	if !strings.HasPrefix(got, "<20>1 ") || !strings.Contains(got, " mail.example.com verta - delivery - {") ||
		!strings.Contains(got, `"event":"bounce"`) {
		t.Errorf("unexpected syslog message: %q", got)
	}
}

// TCP uses octet counting; the local file is written whatever the
// collector does.
func TestForwardTCPFraming(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 2)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		for i := 0; i < 2; i++ {
			lenStr, err := r.ReadString(' ')
			if err != nil {
				return
			}
			n, _ := strconv.Atoi(strings.TrimSpace(lenStr))
			msg := make([]byte, n)
			if _, err := io.ReadFull(r, msg); err != nil {
				return
			}
			got <- string(msg)
		}
	}()

	logs, err := Open(t.TempDir(), Options{Forward: "tcp://" + ln.Addr().String(), Hostname: "mail.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	logs.Service.Info("one", "event", "a")
	logs.Service.Error("two", "event", "b")
	for _, want := range []string{`<22>1 `, `<19>1 `} { // info, error
		select {
		case m := <-got:
			if !strings.HasPrefix(m, want) || !strings.Contains(m, " verta - service - {") {
				t.Errorf("message %q, want prefix %q", m, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("collector received nothing")
		}
	}
	logs.Close()
}

// A collector that is down never blocks or fails the local log, and the
// gap is reported once it is back.
func TestForwardDownThenGap(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close() // nothing listening: dials fail

	dir := t.TempDir()
	logs, err := Open(dir, Options{Forward: "tcp://" + addr})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for i := 0; i < 50; i++ {
		logs.Service.Info("while down")
	}
	if time.Since(start) > time.Second {
		t.Fatal("a dead collector must not slow down logging")
	}
	// Let the forwarder fail its dial and start counting drops.
	deadline := time.Now().Add(5 * time.Second)
	for logs.fwd.peekDropped() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if logs.fwd.peekDropped() == 0 {
		t.Fatal("lines sent while the collector is down should be counted as dropped")
	}
	logs.Close()
}
