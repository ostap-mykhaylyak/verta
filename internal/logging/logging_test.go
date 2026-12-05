package logging

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestOpenWritesJSON(t *testing.T) {
	dir := t.TempDir()
	logs, err := Open(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	logs.Service.Info("starting", "version", "test", "pid", 42)
	if err := logs.Close(); err != nil {
		t.Fatal(err)
	}

	b, err := os.ReadFile(filepath.Join(dir, "verta.log"))
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(b))), &rec); err != nil {
		t.Fatalf("log line is not JSON: %v\n%s", err, b)
	}
	if rec["msg"] != "starting" || rec["version"] != "test" {
		t.Errorf("unexpected record: %v", rec)
	}
	if _, ok := rec["time"]; !ok {
		t.Error("record has no timestamp")
	}
}

// Delivery events go to their own file, and nowhere else.
func TestDeliveryStreamIsSeparate(t *testing.T) {
	dir := t.TempDir()
	logs, err := Open(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	logs.Service.Info("starting")
	logs.Delivery.Info("message delivered", "event", "message_out", "reply_code", 250)
	if err := logs.Close(); err != nil {
		t.Fatal(err)
	}
	svc, _ := os.ReadFile(filepath.Join(dir, "verta.log"))
	dlv, _ := os.ReadFile(filepath.Join(dir, "delivery.log"))
	if strings.Contains(string(svc), "message_out") {
		t.Errorf("delivery event leaked into verta.log: %s", svc)
	}
	if !strings.Contains(string(dlv), `"event":"message_out"`) || strings.Contains(string(dlv), "starting") {
		t.Errorf("delivery.log should hold only delivery events: %s", dlv)
	}
}

func TestReopenAfterRotation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("logrotate-style rename of an open file is not possible on windows")
	}
	dir := t.TempDir()
	logs, err := Open(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer logs.Close()

	streams := map[string]func(string){
		"verta.log":    func(m string) { logs.Service.Info(m) },
		"delivery.log": func(m string) { logs.Delivery.Info(m) },
	}
	for _, write := range streams {
		write("before rotation")
	}

	// Simulate logrotate: move the files away, then SIGHUP -> Reopen.
	for name := range streams {
		path := filepath.Join(dir, name)
		if err := os.Rename(path, path+".1"); err != nil {
			t.Fatal(err)
		}
	}
	if err := logs.Reopen(); err != nil {
		t.Fatal(err)
	}
	for _, write := range streams {
		write("after rotation")
	}

	for name := range streams {
		path := filepath.Join(dir, name)
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "after rotation") {
			t.Errorf("%s: new file missing post-rotation line: %s", name, b)
		}
		old, _ := os.ReadFile(path + ".1")
		if !strings.Contains(string(old), "before rotation") {
			t.Errorf("%s: rotated file missing pre-rotation line: %s", name, old)
		}
	}
}
