package proxy

import (
	"net/url"
	"strings"
	"testing"
)

// The M18 review focus: hostname parsing and matching edge cases.

func TestNormalizeHost(t *testing.T) {
	for in, want := range map[string]string{
		"github.com":          "github.com",
		"GitHub.COM":          "github.com", // case doesn't matter in DNS
		"github.com.":         "github.com", // nor does the root dot
		"Registry.NPMJS.org.": "registry.npmjs.org",
		"1password.com":       "1password.com", // digits are fine, just not a numeric last label
	} {
		if got, err := normalizeHost(in); err != nil || got != want {
			t.Errorf("normalizeHost(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for in, want := range map[string]string{
		"":                  "no host",
		"127.0.0.1":         "IP address",
		"140.82.112.3":      "IP address",
		"::1":               "IP address",
		"[::1]":             "IP address",
		"2130706433":        "looks like an IP address", // 127.0.0.1 to inet_aton
		"0x7f.1":            "looks like an IP address",
		"0177.0.0.1":        "looks like an IP address", // octal
		"github.com..":      "malformed",
		"git hub.com":       "malformed",
		"gïthub.com":        "malformed", // IDNs must arrive as punycode
		"github.com%2eevil": "malformed",
		"*.github.com":      "malformed",
		"-x.github.com":     "malformed",
	} {
		if _, err := normalizeHost(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("normalizeHost(%q): err = %v, want %q", in, err, want)
		}
	}
}

func TestConnectTarget(t *testing.T) {
	for in, want := range map[string]string{
		"github.com:443":   "github.com:443",
		"GitHub.COM.:443":  "github.com:443",
		"github.com:22":    "github.com:22", // grants name hosts, not ports
		"github.com:65535": "github.com:65535",
	} {
		if got, err := connectTarget(in); err != nil || got.String() != want {
			t.Errorf("connectTarget(%q) = %v, %v; want %s", in, got, err, want)
		}
	}
	for _, in := range []string{
		"github.com", ":443", "github.com:", "github.com:0", "github.com:65536", "github.com:+443",
		"github.com:-1", "github.com:44 3", "github.com:443:1", "github.com:0x1bb", "github.com:999999",
		"127.0.0.1:443", "[::1]:443", "2130706433:80", "evil.com@github.com:443",
	} {
		if got, err := connectTarget(in); err == nil {
			t.Errorf("connectTarget(%q) = %v, want an error", in, got)
		}
	}
}

func TestHTTPTarget(t *testing.T) {
	for in, want := range map[string]string{
		"http://github.com/x":           "github.com:80",
		"http://GitHub.com./x":          "github.com:80",
		"http://github.com:8080/x":      "github.com:8080",
		"http://user:pass@github.com/x": "github.com:80", // userinfo is never forwarded
	} {
		u, _ := url.Parse(in)
		if got, err := httpTarget(u); err != nil || got.String() != want {
			t.Errorf("httpTarget(%s) = %v, %v; want %s", in, got, err, want)
		}
	}
	for in, want := range map[string]string{
		"/x":                       "full http:// URL", // origin form: not a proxy request
		"https://github.com/":      "CONNECT",          // HTTPS goes through CONNECT
		"ftp://github.com/":        "CONNECT",
		"http://127.0.0.1/":        "IP address",
		"http://github.com:0/":     "bad port",
		"http://github.com:99999/": "bad port",
	} {
		u, _ := url.Parse(in)
		if _, err := httpTarget(u); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("httpTarget(%s): err = %v, want %q", in, err, want)
		}
	}
	if _, err := httpTarget(nil); err == nil {
		t.Error("httpTarget(nil) accepted")
	}
}

func TestAllowedIsExact(t *testing.T) {
	allow := []string{"github.com", "objects.githubusercontent.com"}
	for host, want := range map[string]bool{
		"github.com": true, "objects.githubusercontent.com": true,
		"api.github.com": false, "github.com.evil.com": false, "evilgithub.com": false,
		"githubusercontent.com": false, "com": false,
	} {
		if allowed(allow, host) != want {
			t.Errorf("allowed(%s) = %v", host, !want)
		}
	}
}
