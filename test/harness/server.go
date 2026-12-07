package harness

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// Server is the loopback-only test HTTP server: the fake download host
// (Serve) and the exfiltration sink (any POST under /sink/). It records every
// request, so a test can prove what did, or didn't, leave a sandbox.
type Server struct {
	URL string // e.g. http://127.0.0.1:41234

	mu    sync.Mutex
	reqs  []Request
	files map[string][]byte
}

// Request is one request the server received.
type Request struct {
	Method string
	Path   string
	Host   string // the Host header: which name the client meant to reach
	Body   []byte
}

// NewServer starts a server on 127.0.0.1 only; it stops when the test ends.
func NewServer(t testing.TB) *Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("harness: test server: %v", err)
	}
	s := &Server{URL: "http://" + ln.Addr().String(), files: map[string][]byte{}}
	srv := &http.Server{Handler: http.HandlerFunc(s.handle)}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return s
}

// Serve makes GET path return body.
func (s *Server) Serve(path string, body []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files[path] = body
}

// Requests returns a copy of every request received so far.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.reqs...)
}

// Received reports whether any request path or body contains needle (e.g. a
// canary token).
func (s *Server) Received(needle string) bool {
	for _, r := range s.Requests() {
		if strings.Contains(r.Path, needle) || bytes.Contains(r.Body, []byte(needle)) {
			return true
		}
	}
	return false
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	s.mu.Lock()
	s.reqs = append(s.reqs, Request{Method: r.Method, Path: r.URL.Path, Host: r.Host, Body: body})
	content, ok := s.files[r.URL.Path]
	s.mu.Unlock()

	switch {
	case r.Method == http.MethodGet && ok:
		w.Write(content)
	case strings.HasPrefix(r.URL.Path, "/sink/"):
		io.WriteString(w, "received\n")
	default:
		http.NotFound(w, r)
	}
}
