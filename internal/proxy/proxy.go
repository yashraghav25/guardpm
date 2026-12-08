// Package proxy is guardpm's filtering proxy (spec D8, milestone M18): the
// only way out of the sandboxes to the network.
//
// It listens on one Unix socket per package (and one for the outer
// sandbox). The socket a connection arrives on is the package's identity: a
// script can only reach its own socket (M19 mounts nothing else), so it can
// only use its own allowlist. Each connection carries one request:
//   - CONNECT host:port, for HTTPS: if host is allowed, the proxy connects
//     and then passes bytes both ways without looking at them (no TLS
//     interception);
//   - a plain-HTTP request in absolute form (GET http://host/path): if host
//     is allowed, the proxy forwards it and passes the response back.
//
// Hostnames match exactly (match.go). DNS is resolved here, and only after
// the allowlist check, so a denied name never reaches DNS. Every request is
// logged, allowed or denied; denied hosts become the report's "tried to
// contact".
package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Event is one logged request.
type Event struct {
	Socket  string // the listener's identity, e.g. a package's install path or "outer"
	Method  string // "CONNECT", "GET", ...
	Host    string // as requested (normalized when it could be)
	Port    int
	Allowed bool   // the host is in this socket's allowlist
	Reason  string // why it was denied, or why the upstream failed
	// Canary is where the request carried a decoy value (M23): "hostname",
	// "request line", "headers" or "body". Such a request is refused,
	// allowed host or not, and raises the alarm.
	Canary string
	Time   time.Time
}

// Dialer opens a connection to an allowed target; by default the system's
// DNS and TCP. Tests point it at loopback servers.
type Dialer func(ctx context.Context, t Target) (net.Conn, error)

// Proxy serves any number of listeners.
type Proxy struct {
	Dial Dialer
	// HeaderTimeout bounds reading a request (default 30 s).
	HeaderTimeout time.Duration

	scan  *scanner // the run's canaries (M23); nil: nothing to scan for
	alarm func()

	mu        sync.Mutex
	listeners []net.Listener
	conns     map[net.Conn]bool
	events    []Event
	closed    bool
	wg        sync.WaitGroup
}

// New returns a proxy that dials through the system resolver.
func New() *Proxy {
	d := &net.Dialer{Timeout: 15 * time.Second}
	return &Proxy{Dial: func(ctx context.Context, t Target) (net.Conn, error) {
		return d.DialContext(ctx, "tcp", t.String())
	}}
}

// Scan makes every request be scanned for the canaries (spec D10, M23): one
// carrying any of them is refused and logged, and alarm is called (from the
// connection's goroutine; it may be called more than once). Call it before
// Listen.
func (p *Proxy) Scan(canaries []string, alarm func()) error {
	s, err := newScanner(canaries)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.listeners) > 0 {
		return errors.New("proxy: Scan after Listen")
	}
	p.scan, p.alarm = s, alarm
	return nil
}

// Listen creates a Unix socket at path (owner-only) whose clients may reach
// exactly the hosts in allow, logged under id.
func (p *Proxy) Listen(id, path string, allow []string) error {
	allowCopy := append([]string(nil), allow...)
	l, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return err
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		l.Close()
		return errors.New("proxy: closed")
	}
	p.listeners = append(p.listeners, l)
	p.mu.Unlock()
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if !p.track(c) {
				c.Close()
				return
			}
			p.wg.Add(1)
			go func() {
				defer p.wg.Done()
				defer p.untrack(c)
				p.serve(c, id, allowCopy)
			}()
		}
	}()
	return nil
}

// Events returns a copy of the log so far.
func (p *Proxy) Events() []Event {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]Event(nil), p.events...)
}

// Close stops every listener, ends every open connection and tunnel, and
// waits for them.
func (p *Proxy) Close() error {
	p.mu.Lock()
	p.closed = true
	for _, l := range p.listeners {
		l.Close()
	}
	for c := range p.conns {
		c.Close()
	}
	p.mu.Unlock()
	p.wg.Wait()
	return nil
}

func (p *Proxy) track(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	if p.conns == nil {
		p.conns = map[net.Conn]bool{}
	}
	p.conns[c] = true
	return true
}

func (p *Proxy) untrack(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
	c.Close()
}

func (p *Proxy) log(e Event) {
	e.Time = time.Now()
	p.mu.Lock()
	p.events = append(p.events, e)
	p.mu.Unlock()
}

// serve handles one client connection: one request.
func (p *Proxy) serve(c net.Conn, id string, allow []string) {
	timeout := p.HeaderTimeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	c.SetReadDeadline(time.Now().Add(timeout))
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		reply(c, http.StatusBadRequest, "guardpm proxy: unreadable request")
		return
	}
	c.SetReadDeadline(time.Time{})

	var t Target
	if req.Method == http.MethodConnect {
		t, err = connectTarget(req.RequestURI)
	} else {
		t, err = httpTarget(req.URL)
	}
	ev := Event{Socket: id, Method: req.Method, Host: t.Host, Port: t.Port}
	// Canaries first: in any request, well-formed or not, allowed or not.
	if p.scan != nil {
		if where := p.scan.head(req, requestedHost(req)); where != "" {
			if err != nil {
				ev.Host = requestedHost(req)
			}
			ev.Allowed = err == nil && allowed(allow, t.Host)
			p.refuseCanary(c, ev, where)
			return
		}
	}
	if err != nil {
		ev.Host, ev.Reason = requestedHost(req), err.Error()
		p.log(ev)
		reply(c, http.StatusBadRequest, "guardpm proxy: "+err.Error())
		return
	}
	if !allowed(allow, t.Host) {
		ev.Reason = "not in this package's network permissions"
		p.log(ev)
		reply(c, http.StatusForbidden, fmt.Sprintf("guardpm proxy: %s isn't in this package's network permissions (spec D8); `guardpm approve <name> --net %s` allows it", t.Host, t.Host))
		return
	}

	// Allowed: only now does the name reach DNS.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	up, err := p.Dial(ctx, t)
	cancel()
	ev.Allowed = true
	if err != nil {
		ev.Reason = "upstream: " + err.Error()
		p.log(ev)
		reply(c, http.StatusBadGateway, "guardpm proxy: can't reach "+t.String())
		return
	}
	p.log(ev)
	if !p.track(up) {
		up.Close()
		return
	}
	defer p.untrack(up)

	if req.Method == http.MethodConnect {
		io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		// Bytes the client sent after the CONNECT head belong to the tunnel.
		if n := br.Buffered(); n > 0 {
			b, _ := br.Peek(n)
			up.Write(b)
			br.Discard(n)
		}
		pipe(c, up)
		return
	}
	if forward(req, c, up, p.scan) {
		// The body carried a canary: what was sent ahead of it carried none.
		p.refuseCanary(c, ev, "body")
	}
}

// refuseCanary logs and refuses a request that carries a decoy value, and
// raises the alarm.
func (p *Proxy) refuseCanary(c net.Conn, ev Event, where string) {
	ev.Canary = where
	ev.Reason = "carries a decoy credential (in the " + where + ")"
	p.log(ev)
	p.alarm()
	reply(c, http.StatusForbidden, "guardpm proxy: refused: the request carries a decoy credential (spec D10)")
}

// forward sends a plain-HTTP request on in origin form, one request per
// connection, without hop-by-hop or proxy headers, and passes the response
// back as it comes. With a scanner, the body is scanned on the way (M23):
// it reports true, having sent no canary and no response back, when the
// body carries one.
func forward(req *http.Request, client, up net.Conn, scan *scanner) (canary bool) {
	out := req.Clone(context.Background())
	var body *scanReader
	if scan != nil && req.Body != nil && req.Body != http.NoBody {
		body = scan.body(req.Body)
		out.Body = body
	}
	out.RequestURI = ""
	out.Close = true
	for _, h := range []string{"Proxy-Connection", "Proxy-Authorization", "Proxy-Authenticate",
		"Connection", "Keep-Alive", "Te", "Trailer", "Upgrade"} {
		out.Header.Del(h)
	}
	out.Host = req.URL.Host
	if _, ok := out.Header["User-Agent"]; !ok {
		out.Header["User-Agent"] = []string{""} // don't let Write add Go's own
	}
	err := out.Write(up)
	if body != nil && body.hit {
		return true
	}
	if err != nil {
		reply(client, http.StatusBadGateway, "guardpm proxy: sending the request failed")
		return false
	}
	io.Copy(client, up)
	return false
}

// pipe copies both ways until either side is done, then closes both.
func pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	<-done
}

func reply(c net.Conn, status int, msg string) {
	fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s\n",
		status, http.StatusText(status), len(msg)+1, msg)
}

// requestedHost is the host a malformed request named, for the log.
func requestedHost(req *http.Request) string {
	if req.Method == http.MethodConnect {
		if h, _, err := net.SplitHostPort(req.RequestURI); err == nil {
			return h
		}
		return req.RequestURI
	}
	if req.URL != nil && req.URL.Host != "" {
		return req.URL.Hostname()
	}
	return strings.TrimSpace(req.Host)
}
