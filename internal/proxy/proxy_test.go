package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// testProxy dials names from a table of loopback servers (standing in for
// DNS), and counts every dial.
type testProxy struct {
	*Proxy
	dir   string
	dials atomic.Int32
	mu    sync.Mutex
	hosts map[string]string // "host:port" → loopback address
}

func newTestProxy(t *testing.T) *testProxy {
	t.Helper()
	tp := &testProxy{Proxy: &Proxy{HeaderTimeout: 5 * time.Second}, dir: t.TempDir(), hosts: map[string]string{}}
	tp.Dial = func(ctx context.Context, tg Target) (net.Conn, error) {
		tp.dials.Add(1)
		tp.mu.Lock()
		addr, ok := tp.hosts[tg.String()]
		tp.mu.Unlock()
		if !ok {
			return nil, errors.New("no such host")
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}
	t.Cleanup(func() { tp.Close() })
	return tp
}

func (tp *testProxy) route(hostport, addr string) {
	tp.mu.Lock()
	tp.hosts[hostport] = addr
	tp.mu.Unlock()
}

func (tp *testProxy) listen(t *testing.T, id string, allow ...string) string {
	t.Helper()
	path := filepath.Join(tp.dir, strings.ReplaceAll(id, "/", "_")+".sock")
	if err := tp.Listen(id, path, allow); err != nil {
		t.Fatal(err)
	}
	return path
}

// send writes a raw request to the socket and reads the response.
func send(t *testing.T, sock, raw string) (*http.Response, string) {
	t.Helper()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(c, raw)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("reading the response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

type seen struct {
	uri, host string
	header    http.Header
	body      string
}

func upstream(t *testing.T) (*httptest.Server, chan seen) {
	t.Helper()
	ch := make(chan seen, 10)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ch <- seen{uri: r.RequestURI, host: r.Host, header: r.Header.Clone(), body: string(b)}
		fmt.Fprint(w, "hello from upstream")
	}))
	t.Cleanup(s.Close)
	return s, ch
}

func TestPlainHTTPAllowed(t *testing.T) {
	tp := newTestProxy(t)
	srv, ch := upstream(t)
	tp.route("allowed.test:80", srv.Listener.Addr().String())
	sock := tp.listen(t, "node_modules/esbuild", "allowed.test")

	resp, body := send(t, sock, "GET http://allowed.test/dl/tool?v=1 HTTP/1.1\r\nHost: allowed.test\r\n"+
		"Proxy-Connection: keep-alive\r\nProxy-Authorization: Basic c2VjcmV0\r\nX-Kept: yes\r\n\r\n")
	if resp.StatusCode != 200 || body != "hello from upstream" {
		t.Fatalf("status %d, body %q", resp.StatusCode, body)
	}
	got := <-ch
	if got.uri != "/dl/tool?v=1" || got.host != "allowed.test" {
		t.Errorf("upstream saw %s with Host %s; want origin form and the URL's host", got.uri, got.host)
	}
	for _, h := range []string{"Proxy-Connection", "Proxy-Authorization"} {
		if got.header.Get(h) != "" {
			t.Errorf("%s was forwarded", h)
		}
	}
	if got.header.Get("X-Kept") != "yes" || strings.Contains(got.header.Get("User-Agent"), "Go-http-client") {
		t.Errorf("headers changed: %v", got.header)
	}
	ev := tp.Events()
	if len(ev) != 1 || !ev[0].Allowed || ev[0].Socket != "node_modules/esbuild" || ev[0].Host != "allowed.test" || ev[0].Port != 80 || ev[0].Method != "GET" {
		t.Errorf("events = %+v", ev)
	}
}

func TestPlainHTTPBody(t *testing.T) {
	tp := newTestProxy(t)
	srv, ch := upstream(t)
	tp.route("allowed.test:80", srv.Listener.Addr().String())
	sock := tp.listen(t, "a", "allowed.test")
	resp, _ := send(t, sock, "POST http://allowed.test/upload HTTP/1.1\r\nHost: allowed.test\r\nContent-Length: 5\r\n\r\nhello")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got := <-ch; got.body != "hello" {
		t.Errorf("upstream body %q", got.body)
	}
}

// echoServer is a TCP server that echoes, standing in for a TLS server:
// a CONNECT tunnel passes bytes without looking at them.
func echoServer(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return l.Addr().String()
}

func TestConnectTunnel(t *testing.T) {
	tp := newTestProxy(t)
	tp.route("allowed.test:443", echoServer(t))
	sock := tp.listen(t, "a", "allowed.test")

	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	// The first bytes of "TLS" arrive in the same write as the CONNECT head:
	// they belong to the tunnel.
	io.WriteString(c, "CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\n\r\nearly-")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT: %v, %v", resp, err)
	}
	io.WriteString(c, "bytes")
	got := make([]byte, len("early-bytes"))
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "early-bytes" {
		t.Errorf("tunnel echoed %q, %v", got, err)
	}
}

// Denied hosts never reach DNS or the network.
func TestDeniedHostsAreNeverDialed(t *testing.T) {
	tp := newTestProxy(t)
	srv, _ := upstream(t)
	tp.route("other.test:80", srv.Listener.Addr().String())
	tp.route("other.test:443", echoServer(t))
	sock := tp.listen(t, "node_modules/evil", "allowed.test")

	for _, raw := range []string{
		"CONNECT other.test:443 HTTP/1.1\r\nHost: other.test:443\r\n\r\n",
		"GET http://other.test/steal HTTP/1.1\r\nHost: other.test\r\n\r\n",
		"CONNECT sub.allowed.test:443 HTTP/1.1\r\n\r\n",
		"CONNECT allowed.test.evil.test:443 HTTP/1.1\r\n\r\n",
	} {
		resp, body := send(t, sock, raw)
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "isn't in this package's network permissions") {
			t.Errorf("%q: status %d, body %q", raw, resp.StatusCode, body)
		}
	}
	if n := tp.dials.Load(); n != 0 {
		t.Errorf("%d dials for denied hosts", n)
	}
	for _, e := range tp.Events() {
		if e.Allowed || e.Socket != "node_modules/evil" || e.Reason == "" {
			t.Errorf("event = %+v", e)
		}
	}
	if ev := tp.Events(); len(ev) != 4 || ev[0].Host != "other.test" || ev[0].Port != 443 {
		t.Errorf("events = %+v", ev)
	}
}

// The socket is the identity: a client on one package's socket can't use
// another package's allowlist.
func TestSocketsAreSeparate(t *testing.T) {
	tp := newTestProxy(t)
	srv, _ := upstream(t)
	tp.route("a.test:80", srv.Listener.Addr().String())
	tp.route("b.test:80", srv.Listener.Addr().String())
	sockA := tp.listen(t, "node_modules/a", "a.test")
	sockB := tp.listen(t, "node_modules/b", "b.test")

	if resp, _ := send(t, sockB, "GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("b reached a's host: %d", resp.StatusCode)
	}
	if resp, _ := send(t, sockA, "GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n"); resp.StatusCode != 200 {
		t.Errorf("a can't reach its own host: %d", resp.StatusCode)
	}
	ev := tp.Events()
	if len(ev) != 2 || ev[0].Socket != "node_modules/b" || ev[0].Allowed || ev[1].Socket != "node_modules/a" || !ev[1].Allowed {
		t.Errorf("events = %+v", ev)
	}
}

func TestMalformedRequestsAreRefused(t *testing.T) {
	tp := newTestProxy(t)
	srv, _ := upstream(t)
	tp.route("allowed.test:80", srv.Listener.Addr().String())
	sock := tp.listen(t, "a", "allowed.test")
	for raw, want := range map[string]string{
		"CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n":                           "IP address",
		"CONNECT [::1]:443 HTTP/1.1\r\n\r\n":                               "IP address",
		"CONNECT allowed.test HTTP/1.1\r\n\r\n":                            "host:port",
		"GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n":                     "full http:// URL",
		"GET https://allowed.test/ HTTP/1.1\r\nHost: allowed.test\r\n\r\n": "CONNECT",
		"GET http://2130706433/ HTTP/1.1\r\nHost: 2130706433\r\n\r\n":      "IP address",
		"this isn't http\r\n\r\n":                                          "unreadable",
	} {
		resp, body := send(t, sock, raw)
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, want) {
			t.Errorf("%q: status %d, body %q; want 400 mentioning %q", raw, resp.StatusCode, body, want)
		}
	}
	if n := tp.dials.Load(); n != 0 {
		t.Errorf("%d dials for malformed requests", n)
	}
}

func TestUpstreamFailure(t *testing.T) {
	tp := newTestProxy(t) // no routes: every dial fails
	sock := tp.listen(t, "a", "allowed.test")
	resp, _ := send(t, sock, "CONNECT allowed.test:443 HTTP/1.1\r\n\r\n")
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status %d", resp.StatusCode)
	}
	if ev := tp.Events(); len(ev) != 1 || !ev[0].Allowed || !strings.Contains(ev[0].Reason, "upstream") {
		t.Errorf("events = %+v", ev)
	}
}

func TestSocketIsOwnerOnly(t *testing.T) {
	tp := newTestProxy(t)
	sock := tp.listen(t, "a")
	fi, err := os.Stat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
}

// Close ends listeners and open tunnels; nothing keeps running.
func TestCloseEndsEverything(t *testing.T) {
	tp := newTestProxy(t)
	tp.route("allowed.test:443", echoServer(t))
	sock := tp.listen(t, "a", "allowed.test")
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "CONNECT allowed.test:443 HTTP/1.1\r\n\r\n")
	br := bufio.NewReader(c)
	if resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect}); err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT: %v, %v", resp, err)
	}
	done := make(chan error, 1)
	go func() { done <- tp.Close() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close hung on an open tunnel")
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := br.ReadByte(); err == nil {
		t.Error("the tunnel is still open after Close")
	}
	if _, err := net.Dial("unix", sock); err == nil {
		t.Error("the socket still accepts connections after Close")
	}
	if err := tp.Listen("b", filepath.Join(tp.dir, "b.sock"), nil); err == nil {
		t.Error("Listen worked after Close")
	}
}

// A client that sends nothing is cut off at the header timeout.
func TestSlowClientTimesOut(t *testing.T) {
	tp := newTestProxy(t)
	tp.HeaderTimeout = 200 * time.Millisecond
	sock := tp.listen(t, "a", "allowed.test")
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Errorf("got %v, %v; want a 400 once the header timeout passes", resp, err)
	}
}

// Whatever Host header a client sends, the upstream sees the allowed URL's
// host: a lying header can't steer the request to another site served from
// the same address (virtual-host routing).
func TestHostHeaderCantSteer(t *testing.T) {
	tp := newTestProxy(t)
	srv, ch := upstream(t)
	tp.route("allowed.test:80", srv.Listener.Addr().String())
	sock := tp.listen(t, "a", "allowed.test")
	for _, header := range []string{"evil.test", "allowed.test:8080", "127.0.0.1"} {
		resp, _ := send(t, sock, "GET http://allowed.test/x HTTP/1.1\r\nHost: "+header+"\r\n\r\n")
		if resp.StatusCode != 200 {
			t.Fatalf("Host %s: status %d", header, resp.StatusCode)
		}
		if got := <-ch; got.host != "allowed.test" {
			t.Errorf("Host %s: upstream saw Host %q, want the URL's host", header, got.host)
		}
	}
	if ev := tp.Events(); len(ev) != 3 || ev[0].Host != "allowed.test" {
		t.Errorf("events = %+v", ev)
	}
}
