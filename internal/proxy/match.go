package proxy

import (
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/yashraghav25/guardpm/internal/policy"
)

// Target is where a client asked to go.
type Target struct {
	Host string // normalized: lowercase, no trailing dot
	Port int
}

func (t Target) String() string { return net.JoinHostPort(t.Host, strconv.Itoa(t.Port)) }

// normalizeHost turns a requested hostname into the form the allowlist uses,
// or says why it can't be allowed (spec D8; the M18 review focus):
//   - case doesn't matter and one trailing dot is the same name (DNS);
//   - IP literals never match: grants name hosts, and an address would skip
//     the name the reviewer approved;
//   - nor does a name whose last label is all digits or hex (2130706433,
//     0x7f.1): some resolvers read those as addresses;
//   - anything else must be a hostname the policy could have granted.
func normalizeHost(h string) (string, error) {
	if h == "" {
		return "", fmt.Errorf("no host")
	}
	if strings.HasPrefix(h, "[") || net.ParseIP(h) != nil {
		return "", fmt.Errorf("%s is an IP address; only hostnames can be allowed", h)
	}
	n := strings.ToLower(strings.TrimSuffix(h, "."))
	if numericName(n) {
		return "", fmt.Errorf("%s looks like an IP address; only hostnames can be allowed", h)
	}
	if err := policy.ValidHost(n); err != nil {
		return "", fmt.Errorf("malformed host: %v", err)
	}
	return n, nil
}

// numericName: the last label is a number (decimal, octal or 0x hex), which
// inet_aton-style parsers accept as (part of) an IPv4 address.
func numericName(h string) bool {
	last := h[strings.LastIndex(h, ".")+1:]
	if last == "" {
		return false
	}
	if strings.HasPrefix(last, "0x") {
		return true
	}
	return strings.Trim(last, "0123456789") == ""
}

// parsePort accepts 1–65535 written as plain digits.
func parsePort(s string) (int, error) {
	if s == "" || strings.Trim(s, "0123456789") != "" || len(s) > 5 {
		return 0, fmt.Errorf("bad port %q", s)
	}
	p, _ := strconv.Atoi(s)
	if p < 1 || p > 65535 {
		return 0, fmt.Errorf("bad port %q", s)
	}
	return p, nil
}

// connectTarget parses a CONNECT request's host:port.
func connectTarget(authority string) (Target, error) {
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		return Target{}, fmt.Errorf("CONNECT needs host:port, got %q", authority)
	}
	return target(host, port)
}

// httpTarget parses a plain-HTTP proxy request: an absolute http:// URL
// (absolute-form, RFC 9112). The client's Host header plays no part: Go's
// request reader replaces it with the URL's host, and forward sends exactly
// that upstream, so a mismatched header can't steer the request to another
// site on the same server (virtual-host routing).
func httpTarget(u *url.URL) (Target, error) {
	if u == nil || !u.IsAbs() || u.Host == "" {
		return Target{}, fmt.Errorf("a proxy request needs a full http:// URL")
	}
	if u.Scheme != "http" {
		return Target{}, fmt.Errorf("%s:// can't go through as plain HTTP; HTTPS uses CONNECT", u.Scheme)
	}
	port := u.Port()
	if port == "" {
		port = "80"
	}
	return target(u.Hostname(), port)
}

func target(host, port string) (Target, error) {
	h, err := normalizeHost(host)
	if err != nil {
		return Target{}, err
	}
	p, err := parsePort(port)
	if err != nil {
		return Target{}, err
	}
	return Target{Host: h, Port: p}, nil
}

// allowed reports whether host (normalized) is on the allowlist: exact
// match only, no wildcards, no parent domains (spec D8).
func allowed(allow []string, host string) bool {
	return slices.Contains(allow, host)
}
