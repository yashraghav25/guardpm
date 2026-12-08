package proxy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// Canary scanning (spec D8, D10, milestone M23): the run's decoy values
// (decoy.Home.Canaries) must never cross the proxy. A request carrying one is
// refused, and the alarm (the M22 kill switch) stops the whole install.
//
// What's scanned is everything the proxy reads of a request: the hostname,
// the request line (also percent-decoded) and the headers of every request,
// allowed or not, and the body of an allowed plain-HTTP request as it's
// forwarded. A denied request's body is never read: nothing of it leaves.
// HTTPS content is never seen (no TLS interception, D8): exfiltration to an
// allowed host over HTTPS is the known miss (benchmark A11).

// prefixLen is how much of a canary the matcher indexes. Every canary is
// longer (the shortest decoy is 20 characters).
const prefixLen = 8

// matcher finds any of a set of values in bytes.
type matcher struct {
	byPrefix map[uint64][]string // by their first prefixLen bytes
	maxLen   int
}

func newMatcher(values []string, fold bool) (*matcher, error) {
	m := &matcher{byPrefix: map[uint64][]string{}}
	for _, v := range values {
		if len(v) < prefixLen {
			return nil, fmt.Errorf("proxy: canary %q is shorter than %d bytes", v, prefixLen)
		}
		if fold {
			v = strings.ToLower(v)
		}
		k := binary.LittleEndian.Uint64([]byte(v))
		m.byPrefix[k] = append(m.byPrefix[k], v)
		m.maxLen = max(m.maxLen, len(v))
	}
	return m, nil
}

// find reports whether b contains any of the values, whole.
func (m *matcher) find(b []byte) bool {
	for i := 0; i+prefixLen <= len(b); i++ {
		for _, v := range m.byPrefix[binary.LittleEndian.Uint64(b[i:])] {
			if bytes.HasPrefix(b[i:], []byte(v)) {
				return true
			}
		}
	}
	return false
}

// scanner holds the run's canaries: exact, for bodies, and lowercased, for
// the request head (hostnames arrive lowercased, whatever the script wrote).
type scanner struct {
	exact, folded *matcher
}

func newScanner(canaries []string) (*scanner, error) {
	exact, err := newMatcher(canaries, false)
	if err != nil {
		return nil, err
	}
	folded, _ := newMatcher(canaries, true)
	return &scanner{exact: exact, folded: folded}, nil
}

// head scans what the proxy has read of a request before deciding on it,
// and says where a canary is: "hostname", "request line", "headers", or ""
// for none.
func (s *scanner) head(req *http.Request, host string) string {
	has := func(text string) bool { return s.folded.find([]byte(strings.ToLower(text))) }
	if has(host) {
		return "hostname"
	}
	line := req.Method + " " + req.RequestURI + " " + req.Proto
	if decoded, err := url.PathUnescape(req.RequestURI); err == nil {
		line += "\n" + decoded
	}
	if has(line) {
		return "request line"
	}
	// req.Host is the URL's host (scanned above): Go's parser drops a
	// full-URL request's Host header, and the proxy never sends it on.
	var h strings.Builder
	names := make([]string, 0, len(req.Header))
	for name := range req.Header {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		for _, v := range req.Header[name] {
			h.WriteString(name + ": " + v + "\n")
		}
	}
	if has(h.String()) {
		return "headers"
	}
	return ""
}

// errCanary stops a body that carries a canary.
var errCanary = errors.New("the request body carries a decoy credential")

// scanReader passes a body on, scanned. The M23 review focus: a canary
// split across reads (chunk boundaries) is still found, and none of it is
// passed on first. The last maxLen-1 bytes are always held back until more
// arrive or the body ends, so every byte passed on has been scanned with
// all of the bytes any canary containing it could span.
type scanReader struct {
	body    io.ReadCloser
	m       *matcher
	pending []byte // scanned, not yet passed on
	buf     []byte
	eof     bool
	hit     bool
}

func (s *scanner) body(r io.ReadCloser) *scanReader {
	return &scanReader{body: r, m: s.exact, buf: make([]byte, 32<<10)}
}

func (r *scanReader) Read(p []byte) (int, error) {
	keep := max(r.m.maxLen-1, 0)
	for {
		if r.hit {
			return 0, errCanary
		}
		safe := len(r.pending) - keep
		if r.eof {
			safe = len(r.pending)
		}
		if safe > 0 {
			n := copy(p, r.pending[:min(safe, len(p))])
			r.pending = r.pending[n:]
			return n, nil
		}
		if r.eof {
			return 0, io.EOF
		}
		n, err := r.body.Read(r.buf)
		if n > 0 {
			// pending holds at least the last keep bytes before this read
			// (they're never passed on early), so this scan sees every
			// canary that ends in the new bytes.
			r.pending = append(r.pending, r.buf[:n]...)
			if r.m.find(r.pending) {
				r.hit, r.pending = true, nil
				continue
			}
		}
		switch {
		case err == io.EOF:
			r.eof = true
		case err != nil:
			return 0, err
		}
	}
}

func (r *scanReader) Close() error { return r.body.Close() }
