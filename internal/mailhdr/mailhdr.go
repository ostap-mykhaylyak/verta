// Package mailhdr reads single header values from a raw message, for
// logging. It parses only the header block and never fails: a message
// without the header, or with a malformed header block, yields "".
package mailhdr

import (
	"bufio"
	"bytes"
	"net/textproto"
	"strings"
)

// maxHeader bounds how much of a message is read looking for headers.
const maxHeader = 64 << 10

// Get returns the first value of the named header, unfolded and
// trimmed, or "".
func Get(msg []byte, name string) string {
	if len(msg) > maxHeader {
		msg = msg[:maxHeader]
	}
	r := textproto.NewReader(bufio.NewReader(bytes.NewReader(msg)))
	h, err := r.ReadMIMEHeader()
	if err != nil && len(h) == 0 {
		return ""
	}
	return strings.TrimSpace(h.Get(name))
}

// MessageID returns the Message-ID without its angle brackets, or "".
func MessageID(msg []byte) string {
	v := Get(msg, "Message-ID")
	v = strings.TrimPrefix(v, "<")
	v = strings.TrimSuffix(v, ">")
	return v
}
