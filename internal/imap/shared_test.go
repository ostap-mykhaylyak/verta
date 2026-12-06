package imap

import (
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	stdtls "crypto/tls"

	"github.com/ostap-mykhaylyak/verta/internal/maildir"
)

// sharedServer serves admin@ (own maildir) with info@ shared read-write
// and news@ shared read-only.
func sharedServer(t *testing.T) (addr, own, info, news string) {
	t.Helper()
	base := t.TempDir()
	own, info, news = filepath.Join(base, "admin"), filepath.Join(base, "info"), filepath.Join(base, "news")
	for _, d := range []string{own, info, news} {
		if err := maildir.EnsureStandardFolders(d); err != nil {
			t.Fatal(err)
		}
	}
	srv := New(Settings{Hostname: "mail.example.com", ImplicitTLS: true, MaxSize: 1 << 20}, Backend{
		Authenticate: func(email, password, ip string) (string, error) {
			if email == "admin@example.com" && password == "pw" {
				return own, nil
			}
			return "", errors.New("invalid credentials")
		},
		Shared: func(user string) []SharedBox {
			return []SharedBox{
				{Label: "info", Owner: "info@example.com", Root: info},
				{Label: "news", Owner: "news@example.com", Root: news, ReadOnly: true},
			}
		},
		Members: func(user string) ([]string, []string) { return []string{"lucia@example.com"}, nil },
	}, 8, slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(stdtls.NewListener(ln, testTLSConfig(t)))
	t.Cleanup(func() { srv.Shutdown(2 * time.Second) })
	return ln.Addr().String(), own, info, news
}

func TestSharedMailboxes(t *testing.T) {
	addr, _, info, news := sharedServer(t)
	seed(t, info, "Ordine 1")
	seed(t, news, "Bollettino")
	c := dial(t, addr)
	c.login()

	if got := strings.Join(c.ok(`NAMESPACE`), "\n"); !strings.Contains(got, `(("Shared." "."))`) {
		t.Errorf("NAMESPACE without the shared namespace: %s", got)
	}
	list := strings.Join(c.ok(`LIST "" "*"`), "\n")
	for _, want := range []string{`"Shared"`, `"Shared.info"`, `"Shared.info.Sent"`, `"Shared.news"`} {
		if !strings.Contains(list, want) {
			t.Errorf("LIST lacks %s:\n%s", want, list)
		}
	}

	// Read-write: select, flag, append.
	sel := strings.Join(c.ok(`SELECT Shared.info`), "\n")
	if !strings.Contains(sel, "* 1 EXISTS") {
		t.Errorf("SELECT Shared.info: %s", sel)
	}
	c.ok(`STORE 1 +FLAGS (\Flagged)`)
	c.ok(`APPEND Shared.info.Drafts {12}` + "\r\nSubject: d\r\n")
	if got := strings.Join(c.ok(`MYRIGHTS Shared.info`), ""); !strings.Contains(got, "lrswipkxtecd") || strings.Contains(got, "a") && strings.HasSuffix(got, "a") {
		t.Errorf("MYRIGHTS Shared.info: %s", got)
	}

	// Read-only: opens read-only even with SELECT; no append, no copy in.
	_, tagged := c.do(`SELECT Shared.news`)
	if !strings.Contains(tagged, "READ-ONLY") {
		t.Errorf("SELECT on a read-only share: %s", tagged)
	}
	if _, tagged := c.do(`STORE 1 +FLAGS (\Seen)`); strings.HasPrefix(tagged, "OK") {
		t.Error("STORE allowed on a read-only share")
	}
	if _, tagged := c.do(`APPEND Shared.news {12}` + "\r\nSubject: d\r\n"); !strings.Contains(tagged, "NOPERM") {
		t.Errorf("APPEND into a read-only share: %s", tagged)
	}
	if got := strings.Join(c.ok(`MYRIGHTS Shared.news`), ""); !strings.HasSuffix(got, " lr") {
		t.Errorf("MYRIGHTS Shared.news: %s", got)
	}
	// Copy out of the read-only share into the user's own mailbox works.
	c.ok(`COPY 1 INBOX`)
	if _, tagged := c.do(`GETACL Shared.news`); !strings.Contains(tagged, "NOPERM") {
		t.Errorf("GETACL on someone else's mailbox: %s", tagged)
	}
	if acl := strings.Join(c.ok(`GETACL INBOX`), ""); !strings.Contains(acl, `"lucia@example.com" lrswipkxtecd`) {
		t.Errorf("GETACL INBOX: %s", acl)
	}
	if _, tagged := c.do(`SETACL INBOX lucia@example.com lr`); !strings.Contains(tagged, "NOPERM") {
		t.Errorf("SETACL: %s", tagged)
	}
}

// Folder names never leave the account: no "..", no separators, and a
// SELECT of a folder that does not exist does not create it.
func TestFolderNamesStayInside(t *testing.T) {
	root := t.TempDir()
	addr := testServer(t, filepath.Join(root, "admin"))
	c := dial(t, addr)
	c.login()
	for _, name := range []string{`"a/../../escape"`, `"Sent/../../../escape"`, `"x\..\..\escape"`} {
		if _, tagged := c.do(`CREATE ` + name); strings.HasPrefix(tagged, "OK") {
			t.Errorf("CREATE %s accepted", name)
		}
		if _, tagged := c.do(`SELECT ` + name); strings.HasPrefix(tagged, "OK") {
			t.Errorf("SELECT %s accepted", name)
		}
	}
	if _, tagged := c.do(`SELECT Nowhere`); strings.HasPrefix(tagged, "OK") {
		t.Error("SELECT of a missing folder succeeded")
	}
	ents, _ := os.ReadDir(root)
	for _, e := range ents {
		if e.Name() != "admin" {
			t.Errorf("something was created outside the account: %s", e.Name())
		}
	}
	if _, err := os.Stat(filepath.Join(root, "admin", ".Nowhere")); err == nil {
		t.Error("SELECT created the folder")
	}
}

// DELETE with a path in the name must not reach a sibling mailbox.
func TestDeleteCannotReachAnotherMailbox(t *testing.T) {
	root := t.TempDir()
	victim := filepath.Join(root, "lucia", "cur")
	if err := os.MkdirAll(victim, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(victim, "1.x:2,S"), []byte("Subject: private\r\n\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := testServer(t, filepath.Join(root, "admin"))
	c := dial(t, addr)
	c.login()
	c.do(`DELETE "a/../../lucia"`)
	if _, err := os.Stat(filepath.Join(victim, "1.x:2,S")); err != nil {
		t.Fatal("DELETE removed another user's mailbox")
	}
}
