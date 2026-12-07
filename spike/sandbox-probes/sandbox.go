package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Fixed paths inside the sandboxes (mirroring spec D6/D7).
const (
	inBin  = "/opt/guardpm/sbxprobe" // this binary, read-only
	inRun  = "/run/guardpm"          // guardpm's run folder (outer only)
	inHome = "/home/sandbox"         // fake HOME
	inSock = "/run/proxy.sock"       // the package's proxy socket (inner only)
)

// harness holds host-side facts shared by every probe.
type harness struct {
	work, runDir, results string
	self                  string // host path of this binary
	hostHome              string
	nodeReal, nodePrefix  string // empty when node isn't installed
	shReal, loaderReal    string
}

func newHarness(work, results string) (*harness, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	h := &harness{work: work, results: results, self: self, runDir: filepath.Join(work, "run")}
	h.hostHome, _ = os.UserHomeDir()
	if p, err := exec.LookPath("node"); err == nil {
		if real, err := filepath.EvalSymlinks(p); err == nil {
			h.nodeReal = real
			h.nodePrefix = filepath.Dir(filepath.Dir(real))
		}
	}
	h.shReal, _ = filepath.EvalSymlinks("/bin/sh")
	h.loaderReal, _ = filepath.EvalSymlinks("/lib64/ld-linux-x86-64.so.2")
	return h, os.MkdirAll(h.runDir, 0o755)
}

// sandboxPATH puts the directory of the node under test first, so `node`
// inside the sandboxes is the same binary the Landlock rules allow. On
// GitHub runners setup-node installs it under /opt/hostedtoolcache, while
// the image also has an unrelated node in /usr/local/bin.
func (h *harness) sandboxPATH() string {
	p := "/usr/local/bin:/usr/bin:/bin"
	if h.nodeReal != "" {
		p = filepath.Dir(h.nodeReal) + ":" + p
	}
	return p
}

// base returns the flags spec D6/D7 plan for BOTH sandbox layers: every
// namespace unshared, killed with the parent, own session (no TIOCSTI),
// empty environment, read-only /usr, fresh /proc, /dev and /tmp.
func (h *harness) base() []string {
	return []string{
		"--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
		"--setenv", "PATH", h.sandboxPATH(),
		"--setenv", "HOME", inHome,
		"--ro-bind", "/usr", "/usr",
		"--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
		"--symlink", "usr/lib64", "/lib64", "--symlink", "usr/sbin", "/sbin",
		"--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
	}
}

// nodeMounts makes node visible when it lives outside /usr (e.g. GitHub's
// hosted tool cache). Paths are identical inside the outer sandbox, so the
// same mounts work for the inner one.
func (h *harness) nodeMounts() []string {
	if h.nodePrefix == "" || strings.HasPrefix(h.nodePrefix+"/", "/usr/") {
		return nil
	}
	return []string{"--ro-bind", h.nodePrefix, h.nodePrefix}
}

// innerArgv is the full argv (starting with "bwrap") for an inner sandbox,
// meant to be run from inside the outer one.
func (h *harness) innerArgv(extra []string, cmd ...string) []string {
	a := append([]string{"bwrap"}, h.base()...)
	a = append(a, "--ro-bind", inBin, inBin)
	a = append(a, h.nodeMounts()...)
	a = append(a, extra...)
	if !slices.Contains(extra, inHome) {
		a = append(a, "--dir", inHome)
	}
	a = append(a, "--")
	return append(a, cmd...)
}

type opts struct {
	outerExtra []string
	innerExtra []string
	seccomp    []byte   // optional seccomp program for the OUTER sandbox
	cmd        []string // command to run in the inner sandbox
	outerOnly  bool     // run cmd directly in the outer sandbox instead, with no inner layer
	timeout    time.Duration
}

// outerArgs are the bwrap arguments (without "bwrap") for the outer sandbox.
func (h *harness) outerArgs(o opts) []string {
	a := h.base()
	a = append(a, "--bind", h.runDir, inRun, "--ro-bind", h.self, inBin, "--dir", inHome)
	a = append(a, h.nodeMounts()...)
	a = append(a, o.outerExtra...)
	if o.seccomp != nil {
		a = append(a, "--seccomp", "3")
	}
	a = append(a, "--")
	if o.outerOnly {
		return append(a, o.cmd...)
	}
	return append(a, h.innerArgv(o.innerExtra, o.cmd...)...)
}

func (h *harness) outerCmd(ctx context.Context, o opts) (*exec.Cmd, error) {
	c := exec.CommandContext(ctx, "bwrap", h.outerArgs(o)...)
	c.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin"}
	if o.seccomp != nil {
		r, w, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(o.seccomp); err != nil {
			return nil, err
		}
		w.Close()
		c.ExtraFiles = []*os.File{r} // becomes fd 3 in bwrap
	}
	return c, nil
}

type runOut struct {
	Stdout, Stderr string
	Code           int
	Err            string
	Dur            time.Duration
}

func (r runOut) kv() map[string]string { return parseKV(r.Stdout) }

func (h *harness) run(o opts) runOut {
	if o.timeout == 0 {
		o.timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), o.timeout)
	defer cancel()
	c, err := h.outerCmd(ctx, o)
	if err != nil {
		return runOut{Code: -1, Err: err.Error()}
	}
	var so, se bytes.Buffer
	c.Stdout, c.Stderr = &so, &se
	start := time.Now()
	err = c.Run()
	out := runOut{Stdout: so.String(), Stderr: se.String(), Dur: time.Since(start)}
	for _, f := range c.ExtraFiles {
		f.Close()
	}
	if err != nil {
		out.Err = err.Error()
		out.Code = -1
		if ee, ok := err.(*exec.ExitError); ok {
			out.Code = ee.ExitCode()
		}
	}
	return out
}

// parseKV reads "key=value" lines printed by the probe scripts.
func parseKV(s string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			m[k] = v
		}
	}
	return m
}
