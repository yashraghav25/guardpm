package run

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/yashraghav25/guardpm/internal/decoy"
	"github.com/yashraghav25/guardpm/internal/doctor"
	"github.com/yashraghav25/guardpm/internal/policy"
	"github.com/yashraghav25/guardpm/internal/proxy"
	"github.com/yashraghav25/guardpm/internal/sandbox"
)

// TestHostsEnv lets the end-to-end tests point test hostnames at their
// loopback server: "name=127.0.0.1,name2=127.0.0.1". Only names under
// .guardpm.test (a reserved name that never resolves on the internet) and
// only loopback addresses are honoured, so it can't redirect real traffic.
const TestHostsEnv = "GUARDPM_TEST_HOSTS"

// testHosts parses TestHostsEnv, keeping only what's safe.
func testHosts(v string) map[string]net.IP {
	out := map[string]net.IP{}
	for _, entry := range strings.Split(v, ",") {
		name, addr, ok := strings.Cut(strings.TrimSpace(entry), "=")
		name = strings.ToLower(name)
		ip := net.ParseIP(addr)
		if !ok || !strings.HasSuffix(name, ".guardpm.test") || ip == nil || !ip.IsLoopback() {
			continue
		}
		out[name] = ip
	}
	return out
}

// newProxy is the run's filtering proxy, dialing through the system's DNS
// (and the test hosts, if any).
func newProxy(hostsEnv string) *proxy.Proxy {
	p := proxy.New()
	hosts := testHosts(hostsEnv)
	if len(hosts) == 0 {
		return p
	}
	system := p.Dial
	p.Dial = func(ctx context.Context, t proxy.Target) (net.Conn, error) {
		if ip, ok := hosts[t.Host]; ok {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(t.Port)))
		}
		return system(ctx, t)
	}
	return p
}

// outerTimeout bounds the whole `npm rebuild`. Each script also has its own
// limit, enforced by the shim (spec D7; --script-timeout arrives in M25).
const outerTimeout = 2 * time.Hour

// System wires a run to the real machine, for the project in dir.
func System(dir string) Env {
	e := Env{
		FS:         func() fs.FS { return os.DirFS(dir) },
		Lstat:      func(name string) (fs.FileInfo, error) { return os.Lstat(filepath.Join(dir, name)) },
		Doctor:     func() doctor.Report { return doctor.Check(doctor.NewHost()) },
		Npm:        npmRunner(dir),
		Environ:    os.Environ(),
		ProjectDir: dir,
		Outer:      runOuter,
		WritePolicy: func(p *policy.Policy) error {
			return policy.WriteFile(dir, p)
		},
		RemovePackage: func(installPath string) error { return removePackage(dir, installPath) },
		Network:       func() Network { return newProxy(os.Getenv(TestHostsEnv)) },
		Watch: func(homes map[string]decoy.Home, alarm func()) (Watcher, error) {
			w, err := decoy.Watch(homes, alarm)
			if err != nil {
				return nil, err // not a nil *decoy.Watcher in an interface
			}
			return w, nil
		},
	}
	// doctor has already checked bwrap; with an old one the inner sandboxes
	// run without --disable-userns and doctor says so (spec D18, U2).
	if bwrap, err := exec.LookPath("bwrap"); err == nil {
		if v, err := sandbox.BwrapVersion(bwrap); err == nil {
			e.Hardening = v.AtLeast(sandbox.MinHardening)
		}
	}
	if self, err := os.Executable(); err == nil {
		if real, err := filepath.EvalSymlinks(self); err == nil {
			e.Self = real
		}
	}
	// doctor has already checked node; if it's missing, the sandbox refuses
	// the empty path with a clear error.
	if node, err := exec.LookPath("node"); err == nil {
		if real, err := filepath.EvalSymlinks(node); err == nil {
			e.NodeDir = filepath.Dir(real)
			_, err := os.Stat(filepath.Join(filepath.Dir(e.NodeDir), "include", "node", "node.h"))
			e.NodeHeaders = err == nil
		}
	}
	return e
}

// removePackage deletes the package installed at installPath (relative to
// the project, from the lockfile) and the links in the node_modules/.bin
// folder beside it that point into it, as npm ci does when an optional
// package's script fails (spec D17).
func removePackage(project, installPath string) error {
	if !strings.HasPrefix(installPath, "node_modules/") || path.Clean(installPath) != installPath ||
		strings.Contains("/"+installPath+"/", "/../") || strings.HasSuffix(installPath, "/node_modules") {
		return fmt.Errorf("refusing to remove %q: not a package's install path", installPath)
	}
	pkgDir := filepath.Join(project, filepath.FromSlash(installPath))
	// The node_modules folder holding it: node_modules/x, or
	// node_modules/@scope/x.
	nm := filepath.Dir(pkgDir)
	if strings.HasPrefix(filepath.Base(nm), "@") {
		nm = filepath.Dir(nm)
	}
	bin := filepath.Join(nm, ".bin")
	links, _ := os.ReadDir(bin)
	for _, l := range links {
		link := filepath.Join(bin, l.Name())
		target, err := os.Readlink(link)
		if err != nil {
			continue
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(bin, target)
		}
		if target == pkgDir || strings.HasPrefix(target, pkgDir+string(filepath.Separator)) {
			if err := os.Remove(link); err != nil {
				return err
			}
		}
	}
	return os.RemoveAll(pkgDir)
}

func runOuter(stop context.Context, o sandbox.Outer, stdout, stderr io.Writer) (sandbox.Result, error) {
	bwrap, err := exec.LookPath("bwrap")
	if err != nil {
		return sandbox.Result{}, errors.New("bubblewrap (bwrap) isn't installed")
	}
	args, err := o.Args()
	if err != nil {
		return sandbox.Result{}, err
	}
	return sandbox.Run(stop, bwrap, args, outerTimeout, stdout, stderr)
}

// npmRunner runs npm in dir, streaming its output.
//
// npm runs in its own process group, and when stop ends (an interrupt, M27)
// the whole group is killed: npm, and whatever it started (the project's
// own scripts, in phase 5), not npm alone, which would leave them running.
// A terminal's Ctrl-C reaches guardpm, which stops them.
func npmRunner(dir string) func(stop context.Context, args, env []string, stdout, stderr io.Writer) (int, error) {
	return func(stop context.Context, args, env []string, stdout, stderr io.Writer) (int, error) {
		npm, err := exec.LookPath("npm")
		if err != nil {
			return 0, errNoNpm
		}
		cmd := exec.CommandContext(stop, npm, args...)
		cmd.Dir, cmd.Env = dir, env
		cmd.Stdin = nil // never prompt
		cmd.Stdout, cmd.Stderr = stdout, stderr
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
		cmd.WaitDelay = 2 * time.Second
		err = cmd.Run()
		var exitErr *exec.ExitError
		switch {
		case err == nil:
			return 0, nil
		case errors.As(err, &exitErr):
			return exitErr.ExitCode(), nil
		default:
			return 0, err
		}
	}
}
