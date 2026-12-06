package explain

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/ostap-mykhaylyak/verta/internal/config"
	"github.com/ostap-mykhaylyak/verta/internal/filter"
)

func testConfig() *config.Config {
	return &config.Config{
		Domains: []config.Domain{{Name: "example.com",
			Aliases:      map[string]config.Targets{"info": {"mario"}, "staff": {"mario", "lucia"}},
			InternalOnly: map[string]bool{"staff": true},
			CatchAll:     config.Targets{"lucia"},
		}},
		Users: []config.User{
			{Email: "mario@example.com", Maildir: "/m/mario", Filters: []filter.Rule{{From: "newsletter", Folder: "News"}},
				Account: config.Account{PasswordHash: "$argon2id$x", Disabled: true}},
			{Email: "lucia@example.com", Maildir: "/m/lucia"},
		},
	}
}

func TestExplain(t *testing.T) {
	cfg := testConfig()
	now := time.Now()
	kinds := map[string]string{
		"mario@example.com":     "mailbox",
		"info@example.com":      "alias",
		"mario+x@example.com":   "subaddress",
		"nobody@example.com":    "catch_all",
		"someone@elsewhere.org": "not_hosted",
	}
	for addr, want := range kinds {
		if got := Explain(cfg, addr, now).Kind; got != want {
			t.Errorf("%s: kind %s, want %s", addr, got, want)
		}
	}
	r := Explain(cfg, "mario@example.com", now)
	if r.Account == nil || !r.Account.Disabled || len(r.Account.Filters) != 1 {
		t.Fatalf("account %+v", r.Account)
	}
	var out bytes.Buffer
	r.Print(&out)
	for _, want := range []string{"alias info@example.com", "alias staff@example.com", "DISABLED", `if from "newsletter" -> folder "News"`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("explain output lacks %q:\n%s", want, out.String())
		}
	}
	if l := Explain(cfg, "lucia@example.com", now); !strings.Contains(strings.Join(l.ReachedBy, ","), "catch-all of example.com") {
		t.Errorf("lucia reached by %v", l.ReachedBy)
	}
	if !Explain(cfg, "staff@example.com", now).InternalOnly {
		t.Error("staff should be internal only")
	}
}

func TestTestFilter(t *testing.T) {
	msg := []byte("From: Shop <newsletter@shop.test>\r\nTo: mario@example.com\r\nSubject: deals\r\n\r\nx\r\n")
	_, res := TestFilter(testConfig(), "info@example.com", "", msg, time.Now())
	if len(res) != 1 || res[0].Folder != "News" || len(res[0].Matched) != 1 {
		t.Errorf("results %+v", res)
	}
}
