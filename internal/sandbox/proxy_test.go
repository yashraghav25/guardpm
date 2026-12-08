package sandbox

import (
	"slices"
	"strings"
	"testing"
)

// The M19 review focus: no sandbox ever gets a socket other than its own.

const runDir = "/tmp/guardpm-run-1"

func withSocket() Inner {
	in := base()
	in.ProxySocket = runDir + "/net/3.sock"
	return in
}

func TestInnerMountsOnlyItsOwnSocket(t *testing.T) {
	plain := mounts(args(t, base()))
	got := mounts(args(t, withSocket()))
	if len(got) != len(plain)+1 {
		t.Fatalf("a socket added %d mounts, want exactly 1:\n%v", len(got)-len(plain), got)
	}
	i := index(got, "--ro-bind", InsideProxySocket)
	if i < 0 || got[i].src != runDir+"/net/3.sock" {
		t.Fatalf("the socket isn't mounted read-only at %s: %v", InsideProxySocket, got)
	}
	for _, m := range got {
		if strings.HasPrefix(m.src, runDir) && m.src != runDir+"/net/3.sock" {
			t.Errorf("%s mounts %s from the run folder: only the package's own socket may be", m.op, m.src)
		}
	}
	// Mounted before the root turns read-only.
	if i > index(got, "--remount-ro", "/") {
		t.Error("the socket is mounted after --remount-ro")
	}
}

func TestInnerRunsUnderForward(t *testing.T) {
	a := args(t, withSocket())
	i := slices.Index(a, "--chdir")
	cmd := a[i+3:] // after "--chdir DIR --"
	want := []string{InsideSelf, "__forward", "--socket", InsideProxySocket, "--listen", ProxyListen, "--", "/bin/sh", "-c", "node install.js"}
	if !slices.Equal(cmd, want) {
		t.Errorf("command = %v\nwant %v", cmd, want)
	}
	// Without a socket, nothing to forward to.
	a = args(t, base())
	if slices.Contains(a, "__forward") {
		t.Error("__forward without a socket")
	}
}

func TestProxyEnvironment(t *testing.T) {
	env := setenv(args(t, withSocket()))
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "npm_config_proxy", "npm_config_https_proxy"} {
		if env[k] != "http://"+ProxyListen {
			t.Errorf("%s = %q", k, env[k])
		}
	}
	if env["NODE_USE_ENV_PROXY"] != "1" {
		t.Error("node isn't told to use the proxy")
	}
	for _, k := range []string{"NO_PROXY", "no_proxy", "ALL_PROXY"} {
		if _, ok := env[k]; ok {
			t.Errorf("%s is set", k)
		}
	}
	if _, ok := setenv(args(t, base()))["HTTP_PROXY"]; ok {
		t.Error("proxy variables without a socket")
	}
	// Nobody can point a script elsewhere through Env.
	for _, k := range []string{"HTTP_PROXY", "https_proxy", "npm_config_proxy", "NO_PROXY", "no_proxy", "NODE_USE_ENV_PROXY"} {
		in := withSocket()
		in.Env = map[string]string{k: "http://evil.example:8080"}
		if _, err := in.Args(); err == nil {
			t.Errorf("Env could set %s", k)
		}
		if !Reserved(k) {
			t.Errorf("%s isn't reserved", k)
		}
	}
	in := withSocket()
	in.ProxySocket = "relative.sock"
	if _, err := in.Args(); err == nil {
		t.Error("a relative socket path was accepted")
	}
}

func TestOuterSocket(t *testing.T) {
	o := outerBase()
	o.ProxySocket = "/tmp/guardpm-run-123/net/outer.sock"
	a := outerArgs(t, o)
	if !slices.Contains(a, "__forward") || setenv(a)["HTTPS_PROXY"] != "http://"+ProxyListen {
		t.Errorf("the outer sandbox isn't wired to its socket: %v", a)
	}
	// Its socket is in the run folder (already mounted), nowhere else.
	if len(mounts(a)) != len(mounts(outerArgs(t, outerBase()))) {
		t.Error("the outer socket added a mount")
	}
	for _, bad := range []string{"/tmp/elsewhere.sock", "/tmp/guardpm-run-123", "/tmp/guardpm-run-123/../x.sock"} {
		o.ProxySocket = bad
		if _, err := o.Args(); err == nil {
			t.Errorf("outer socket %s accepted", bad)
		}
	}
}

func setenv(a []string) map[string]string {
	env := map[string]string{}
	for i := 0; i < len(a); i++ {
		if a[i] == "--setenv" {
			env[a[i+1]] = a[i+2]
			i += 2
		}
	}
	return env
}

// M21: a package's own decoy home, read-only, as HOME; nothing else of the
// run folder (where every package's home lives).
func TestInnerMountsItsOwnDecoyHome(t *testing.T) {
	in := withSocket()
	in.HomeDir = runDir + "/homes/3"
	ms := mounts(args(t, in))
	i := index(ms, "--ro-bind", InsideHome)
	if i < 0 || ms[i].src != runDir+"/homes/3" {
		t.Fatalf("the decoy home isn't mounted read-only as HOME: %v", ms)
	}
	if index(ms, "--dir", InsideHome) >= 0 {
		t.Error("HOME is also an empty folder")
	}
	for _, m := range ms {
		if strings.HasPrefix(m.src, runDir) && m.src != in.HomeDir && m.src != in.ProxySocket {
			t.Errorf("%s mounts %s from the run folder", m.op, m.src)
		}
	}
	if setenv(args(t, in))["HOME"] != InsideHome {
		t.Error("HOME doesn't point at the decoy home")
	}
	in.HomeDir = "homes/3"
	if _, err := in.Args(); err == nil {
		t.Error("a relative home was accepted")
	}
}
