package mailhdr

import "testing"

func TestMessageID(t *testing.T) {
	cases := map[string]string{
		"Subject: x\r\nMessage-ID: <abc@example.org>\r\n\r\nbody": "abc@example.org",
		"Message-Id:\r\n <folded@example.org>\r\n\r\nbody":        "folded@example.org",
		"Subject: none\r\n\r\nbody":                               "",
		"not a header block at all":                               "",
		"":                                                        "",
	}
	for in, want := range cases {
		if got := MessageID([]byte(in)); got != want {
			t.Errorf("MessageID(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestGetStopsAtBody(t *testing.T) {
	msg := "Subject: s\r\n\r\nMessage-ID: <in-body@example.org>\r\n"
	if got := MessageID([]byte(msg)); got != "" {
		t.Errorf("a header-like line in the body must not count: %q", got)
	}
}
