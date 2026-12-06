package api

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ostap-mykhaylyak/verta/internal/auth"
	"github.com/ostap-mykhaylyak/verta/internal/config"
	"github.com/ostap-mykhaylyak/verta/internal/domainedit"
)

const domainFile = `# Example customer, managed by hand and by the API.
name: example.com
aliases:
  info: mario   # the front desk
users:
  # The owner.
  - email: mario@example.com
    maildir: /var/mail/example.com/mario
    password_hash: "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$q1YkYWjm9jT8sMuqXt8zGJfhY8QhpUKGYs1hK2fBTnM"
`

// writeAPI serves the API over a real configuration on disk, with the
// editor wired and reloads re-reading the files.
func writeAPI(t *testing.T, allow bool) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	main := "server:\n  hostname: mail.example.com\napi:\n  allow_writes: " + map[bool]string{true: "true", false: "false"}[allow] + "\n"
	os.WriteFile(cfgPath, []byte(main), 0o640)
	os.MkdirAll(filepath.Join(dir, "domains"), 0o750)
	os.WriteFile(filepath.Join(dir, "domains", "example.com.yaml"), []byte(domainFile), 0o640)

	var cur atomic.Pointer[config.Config]
	load := func() error {
		cfg, err := config.Load(cfgPath)
		if err != nil {
			return err
		}
		cur.Store(cfg)
		return nil
	}
	if err := load(); err != nil {
		t.Fatal(err)
	}
	get := func() *config.Config { return cur.Load() }
	s := New(":0", []string{testKey}, Deps{
		Config:    get,
		Reload:    load,
		QueueSize: func() int { return 0 },
		Started:   time.Now(),
		Editor:    &domainedit.Editor{CfgPath: cfgPath, Config: get, Reload: load},
	}, slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	return s, filepath.Join(dir, "domains", "example.com.yaml")
}

func send(t *testing.T, s *Server, method, path, body string) (*httptest.ResponseRecorder, map[string]string) {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.RemoteAddr = "192.0.2.10:1234"
	req.Header.Set("Authorization", "Bearer "+testKey)
	w := httptest.NewRecorder()
	s.http.Handler.ServeHTTP(w, req)
	out := map[string]string{}
	json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

func TestWritesOffByDefault(t *testing.T) {
	s, _ := writeAPI(t, false)
	if w, _ := send(t, s, "POST", "/api/v1/users", `{"email":"lucia@example.com"}`); w.Code != http.StatusForbidden {
		t.Fatalf("create with writes off = %d, want 403", w.Code)
	}
}

func TestAccountLifecycle(t *testing.T) {
	s, file := writeAPI(t, true)
	cfg := func() *config.Config { return s.deps.Config() }

	// Create with a generated password, returned once.
	w, out := send(t, s, "POST", "/api/v1/users", `{"email":"Lucia@example.com","quota":"2G"}`)
	if w.Code != http.StatusCreated || len(out["password"]) < 20 {
		t.Fatalf("create: %d %v", w.Code, out)
	}
	lucia, ok := cfg().Account("lucia@example.com")
	if !ok || !auth.VerifyPassword(lucia.PasswordHash, out["password"]) {
		t.Fatal("the new account does not log in with the returned password")
	}
	if w, _ := send(t, s, "POST", "/api/v1/users", `{"email":"info@example.com"}`); w.Code != http.StatusConflict {
		t.Errorf("creating over an alias = %d, want 409", w.Code)
	}
	if w, _ := send(t, s, "POST", "/api/v1/users", `{"email":"x@example.com","password":"short"}`); w.Code != http.StatusBadRequest {
		t.Errorf("short password = %d, want 400", w.Code)
	}

	// Password, suspension, vacation, app passwords.
	if w, _ := send(t, s, "PUT", "/api/v1/users/mario@example.com/password", `{"password":"a-long-enough-password"}`); w.Code != 200 {
		t.Fatalf("password: %d", w.Code)
	}
	mario, _ := cfg().Account("mario@example.com")
	if !auth.VerifyPassword(mario.PasswordHash, "a-long-enough-password") {
		t.Error("password not changed")
	}
	send(t, s, "POST", "/api/v1/users/mario@example.com/disable", "")
	if mario, _ := cfg().Account("mario@example.com"); !mario.Disabled {
		t.Error("not disabled")
	}
	send(t, s, "POST", "/api/v1/users/mario@example.com/enable", "")
	if mario, _ := cfg().Account("mario@example.com"); mario.Disabled {
		t.Error("not enabled again")
	}
	if w, _ := send(t, s, "PUT", "/api/v1/users/mario@example.com/vacation",
		`{"from":"2026-12-22","until":"2027-01-06","body":"Rientro il 7 gennaio.\nGrazie."}`); w.Code != 200 {
		t.Fatalf("vacation: %d", w.Code)
	}
	if mario, _ := cfg().Account("mario@example.com"); mario.Vacation == nil || mario.Vacation.Days != 7 {
		t.Error("vacation not set")
	}
	if w, _ := send(t, s, "PUT", "/api/v1/users/mario@example.com/vacation", `{"from":"2026-12-22"}`); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("vacation without body = %d, want 422", w.Code)
	}
	w, out = send(t, s, "POST", "/api/v1/users/mario@example.com/app-passwords", `{"name":"phone","protocols":["imap"]}`)
	if w.Code != http.StatusCreated || out["password"] == "" {
		t.Fatalf("app password: %d %v", w.Code, out)
	}
	if mario, _ := cfg().Account("mario@example.com"); len(mario.AppPasswords) != 1 ||
		!auth.VerifyPassword(mario.AppPasswords[0].PasswordHash, out["password"]) {
		t.Error("app password not stored")
	}
	if w, _ := send(t, s, "POST", "/api/v1/users/mario@example.com/app-passwords", `{"name":"PHONE"}`); w.Code != http.StatusConflict {
		t.Errorf("duplicate app password = %d, want 409", w.Code)
	}
	if os.Getenv("VERTA_SHOW_FILE") != "" {
		b, _ := os.ReadFile(file)
		t.Logf("domain file:\n%s", b)
	}
	if w, _ := send(t, s, "DELETE", "/api/v1/users/mario@example.com/app-passwords/phone", ""); w.Code != 200 {
		t.Errorf("revoke: %d", w.Code)
	}
	if w, _ := send(t, s, "DELETE", "/api/v1/users/mario@example.com/vacation", ""); w.Code != 200 {
		t.Errorf("vacation off: %d", w.Code)
	}
	if w, _ := send(t, s, "DELETE", "/api/v1/users/lucia@example.com", ""); w.Code != 200 {
		t.Errorf("delete: %d", w.Code)
	}
	if _, ok := cfg().Account("lucia@example.com"); ok {
		t.Error("lucia still exists")
	}
	if w, _ := send(t, s, "PUT", "/api/v1/users/ghost@example.com/password", `{}`); w.Code != http.StatusNotFound {
		t.Errorf("unknown account = %d, want 404", w.Code)
	}

	// The hand-written comments survived every edit.
	b, _ := os.ReadFile(file)
	for _, c := range []string{"# Example customer", "# the front desk", "# The owner."} {
		if !strings.Contains(string(b), c) {
			t.Errorf("comment %q lost:\n%s", c, b)
		}
	}
}

func TestAccountChangesAreAudited(t *testing.T) {
	s, _ := writeAPI(t, true)
	var buf syncBuf
	s.log = slog.New(slog.NewJSONHandler(&buf, nil))
	send(t, s, "POST", "/api/v1/users/mario@example.com/disable", "")
	line := buf.String()
	for _, want := range []string{`"event":"account_change"`, `"action":"disable"`, `"user":"mario@example.com"`, `"key_id":"` + KeyID(testKey) + `"`} {
		if !strings.Contains(line, want) {
			t.Errorf("audit line lacks %s: %s", want, line)
		}
	}
}

type syncBuf struct{ bytes.Buffer }
