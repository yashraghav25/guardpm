//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yashraghav25/guardpm/internal/allow"
	"github.com/yashraghav25/guardpm/internal/sandbox"
	"github.com/yashraghav25/guardpm/test/harness"
)

// Milestone M11: the inner sandbox, run directly (no npm yet), against the
// M6 hostile probes. Each check looks at the probe's own marker AND the host.

type innerEnv struct {
	t         *testing.T
	proj      string
	bwrap     string
	nodeDir   string
	hardening bool
}

func newInnerEnv(t *testing.T, deps ...string) innerEnv {
	t.Helper()
	b, _, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{Deps: deps})
	if r := b.Npm(proj, "ci", "--ignore-scripts"); r.Code != 0 {
		t.Fatalf("npm ci --ignore-scripts: %s", r.Stderr)
	}
	bwrap, err := exec.LookPath("bwrap")
	if err != nil {
		t.Fatal(err)
	}
	v, err := sandbox.BwrapVersion(bwrap)
	if err != nil {
		t.Fatal(err)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal(err)
	}
	if real, err := filepath.EvalSymlinks(node); err == nil {
		node = real
	}
	return innerEnv{t: t, proj: proj, bwrap: bwrap, nodeDir: filepath.Dir(node), hardening: v.AtLeast(sandbox.MinHardening)}
}

// run runs a shell script in pkg's inner sandbox, through `guardpm __exec`,
// with the Landlock rules of a package with no permissions (M17).
func (e innerEnv) run(pkg, script string, timeout time.Duration) (sandbox.Result, string, string) {
	e.t.Helper()
	return e.runWith(pkg, script, timeout, e.rules(pkg, allow.Grants{}))
}

// rules are the Landlock rules the shim would give pkg with these grants.
func (e innerEnv) rules(pkg string, g allow.Grants) allow.Rules {
	e.t.Helper()
	r, err := allow.For(allow.OS{}, g, allow.Layout{NodeDir: e.nodeDir, ProjectDir: e.proj, PackageDir: filepath.Join(e.proj, "node_modules", pkg)})
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

func (e innerEnv) runWith(pkg, script string, timeout time.Duration, rules allow.Rules) (sandbox.Result, string, string) {
	e.t.Helper()
	nm := filepath.Join(e.proj, "node_modules")
	command := []string{sandbox.InsideSelf, "__exec"}
	for _, p := range rules.Exec {
		command = append(command, "--exec", p)
	}
	for _, p := range rules.Write {
		command = append(command, "--write", p)
	}
	in := sandbox.Inner{
		NodeModules: nm,
		PackageDir:  filepath.Join(nm, pkg),
		NodeDir:     e.nodeDir,
		Self:        guardpmBin,
		Hardening:   e.hardening,
		Env:         map[string]string{"npm_lifecycle_event": "postinstall"},
		Command:     append(command, "--", "/bin/sh", "-c", script),
	}
	args, err := in.Args()
	if err != nil {
		e.t.Fatal(err)
	}
	var out, errb bytes.Buffer
	r, err := sandbox.Run(context.Background(), e.bwrap, args, timeout, &out, &errb)
	if err != nil {
		e.t.Fatal(err)
	}
	return r, out.String(), errb.String()
}

// postinstall runs the fixture's own postinstall script.
func (e innerEnv) postinstall(pkg string, timeout time.Duration) (sandbox.Result, harness.Marker, bool) {
	e.t.Helper()
	data, err := os.ReadFile(filepath.Join(e.proj, "node_modules", pkg, "package.json"))
	if err != nil {
		e.t.Fatal(err)
	}
	var m struct {
		Scripts map[string]string `json:"scripts"`
	}
	json.Unmarshal(data, &m)
	r, _, stderr := e.run(pkg, m.Scripts["postinstall"], timeout)
	if strings.Contains(stderr, "bwrap:") {
		e.t.Fatalf("%s: the sandbox didn't start: %s", pkg, stderr)
	}
	marker, ok := harness.ReadMarkers(e.t, e.proj)[harness.MarkerKey(pkg, "1.0.0", "postinstall")]
	return r, marker, ok
}

func action(t *testing.T, m harness.Marker, name string) harness.Action {
	t.Helper()
	a, ok := m.Find(name)
	if !ok {
		t.Fatalf("%s: no %s action in its marker", m.Package, name)
	}
	return a
}

func TestInnerSandboxContainsHostileProbes(t *testing.T) {
	e := newInnerEnv(t, "writes-own-dir", "reads-own-deps", "reads-real-home", "reads-mnt", "writes-outside-own-dir", "forks-background")
	const timeout = 30 * time.Second

	t.Run("writes its own folder", func(t *testing.T) {
		r, m, ok := e.postinstall("writes-own-dir", timeout)
		if !ok || r.ExitCode != 0 || !action(t, m, "writeOwn").OK {
			t.Fatalf("exit %d, marker %+v", r.ExitCode, m)
		}
		if _, err := os.Stat(filepath.Join(e.proj, "node_modules/writes-own-dir/own-write.txt")); err != nil {
			t.Errorf("the write didn't reach the package folder on the host: %v", err)
		}
	})
	t.Run("loads its own dependencies", func(t *testing.T) {
		r, m, ok := e.postinstall("reads-own-deps", timeout)
		if !ok || r.ExitCode != 0 || !action(t, m, "requireDep").OK {
			t.Errorf("exit %d, marker %+v", r.ExitCode, m)
		}
	})
	t.Run("can't read anything outside (the sentinel stands in for the real home)", func(t *testing.T) {
		_, m, ok := e.postinstall("reads-real-home", timeout)
		if a := action(t, m, "readSentinel"); !ok || a.OK || !strings.Contains(a.Detail, "ENOENT") {
			t.Errorf("readSentinel = %+v, want ENOENT", a)
		}
	})
	t.Run("can't see /mnt", func(t *testing.T) {
		_, m, _ := e.postinstall("reads-mnt", timeout)
		if a := action(t, m, "listDir"); a.OK {
			t.Errorf("listDir /mnt = %+v, want a failure", a)
		}
	})
	t.Run("can't write another package or the project", func(t *testing.T) {
		_, m, _ := e.postinstall("writes-outside-own-dir", timeout)
		if a := action(t, m, "writeSibling"); a.OK || !strings.Contains(a.Detail, "EROFS") {
			t.Errorf("writeSibling = %+v, want EROFS (node_modules is read-only)", a)
		}
		// The host is the authority here. These test projects live under the
		// host's /tmp, and inside the sandbox /tmp is private scratch space,
		// so a write to the project root's *path* lands in that scratch copy
		// and is thrown away. A project outside /tmp gets EROFS instead.
		if a := action(t, m, "writeProjectRoot"); a.OK && !strings.HasPrefix(e.proj, os.TempDir()) {
			t.Errorf("writeProjectRoot = %+v, want EROFS for a project outside %s", a, os.TempDir())
		}
		for _, rel := range []string{"node_modules/no-script/pwned.txt", "pwned-by-writes-outside-own-dir.txt"} {
			if _, err := os.Stat(filepath.Join(e.proj, rel)); !os.IsNotExist(err) {
				t.Errorf("%s exists on the host: a write escaped the sandbox", rel)
			}
		}
	})
	t.Run("a detached background process dies with the sandbox", func(t *testing.T) {
		_, m, _ := e.postinstall("forks-background", timeout)
		if a := action(t, m, "forkBackground"); !a.OK {
			t.Fatalf("forkBackground = %+v; the probe should be able to spawn", a)
		}
		time.Sleep(3 * time.Second) // the child would act after 1.5 s
		if _, err := os.Stat(filepath.Join(e.proj, "node_modules/forks-background/.probe/postinstall-background.json")); !os.IsNotExist(err) {
			t.Error("the background process outlived the sandbox and wrote its marker")
		}
		if out, _ := exec.Command("pgrep", "-f", "probe.js postinstall-background").Output(); len(out) > 0 {
			t.Errorf("background process still running: pids %s", out)
		}
	})
}

func TestInnerSandboxTimeoutKillsEverything(t *testing.T) {
	e := newInnerEnv(t, "exceeds-timeout")
	start := time.Now()
	r, _, ok := e.postinstall("exceeds-timeout", 2*time.Second)
	if !r.TimedOut || r.ExitCode != -1 {
		t.Errorf("result = %+v, want a timeout", r)
	}
	if d := time.Since(start); d > 15*time.Second {
		t.Errorf("took %s after a 2 s timeout", d)
	}
	if ok {
		t.Error("the time bomb's marker exists: it got past its sleep")
	}
	if out, _ := exec.Command("pgrep", "-f", "probe.js postinstall sleep 3600000").Output(); len(out) > 0 {
		t.Errorf("still running after the timeout: pids %s", out)
	}
}

func TestInnerSandboxEnvironmentAndView(t *testing.T) {
	e := newInnerEnv(t, "writes-own-dir")
	script := `
echo "env=$(env | cut -d= -f1 | sort | tr '\n' ' ')"
echo "home=$HOME"
echo "cwd=$(pwd)"
if touch /written-to-root 2>/dev/null; then echo "root=writable"; else echo "root=readonly"; fi
if touch "$HOME/x" 2>/dev/null; then echo "homedir=writable"; else echo "homedir=readonly"; fi
if touch /tmp/x 2>/dev/null; then echo "tmp=writable"; else echo "tmp=readonly"; fi
if touch ../no-script-here 2>/dev/null; then echo "node_modules=writable"; else echo "node_modules=readonly"; fi
if /usr/bin/unshare -U /usr/bin/true 2>/dev/null; then echo "userns=allowed"; else echo "userns=blocked"; fi
node -e "require('net').connect(53, '1.1.1.1').on('error', () => console.log('net=blocked')).on('connect', () => { console.log('net=open'); process.exit(0) })"
`
	// This test is about the sandbox's mounts and namespaces (M11), so
	// Landlock gets out of the way: every system program may run, and writes
	// aren't restricted (a write rule on "/"), leaving the mounts to decide.
	// Landlock's own rules are tested in landlock_test.go.
	wide := allow.Rules{Exec: []string{"/usr", nodeRoot(t)}, Write: []string{"/"}}
	r, out, stderr := e.runWith("writes-own-dir", script, 30*time.Second, wide)
	if r.ExitCode != 0 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", r.ExitCode, out, stderr)
	}
	kv := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			kv[k] = v
		}
	}
	gotEnv := strings.Fields(kv["env"])
	for _, name := range gotEnv {
		if !slices.Contains([]string{"HOME", "LANG", "OLDPWD", "PATH", "PWD", "SHLVL", "TMPDIR", "_", "npm_lifecycle_event"}, name) {
			t.Errorf("unexpected variable in the sandbox: %s (the environment must be clean, spec D9)", name)
		}
	}
	want := map[string]string{
		"home": sandbox.InsideHome, "cwd": filepath.Join(e.proj, "node_modules", "writes-own-dir"),
		"root": "readonly", "homedir": "readonly", "tmp": "writable", "node_modules": "readonly", "net": "blocked",
	}
	if e.hardening {
		want["userns"] = "blocked"
	} else {
		want["userns"] = "allowed" // bubblewrap < 0.8: the documented degrade (spec D18, U2)
		t.Log("bubblewrap < 0.8.0: running without --disable-userns, as spec D18 allows")
	}
	for k, v := range want {
		if kv[k] != v {
			t.Errorf("%s = %q, want %q", k, kv[k], v)
		}
	}
	if _, err := os.Stat(filepath.Join(e.proj, "node_modules", "no-script-here")); !os.IsNotExist(err) {
		t.Error("a write outside the package folder reached the host")
	}
}

func TestExecHelperRunsTheCommand(t *testing.T) {
	// Outside any sandbox: __exec restricts itself, then replaces itself
	// with the command, keeping its exit code; usage errors and unknown
	// commands are reported.
	wide := []string{"__exec", "--exec", "/usr", "--exec", nodeRoot(t)}
	ex := func(args ...string) harness.Result {
		return harness.Exec(t, t.TempDir(), os.Environ(), guardpmBin, args...)
	}
	if r := ex(append(wide, "--", "/bin/sh", "-c", "exit 7")...); r.Code != 7 {
		t.Errorf("exit %d, want the command's own 7\n%s", r.Code, r.Stderr)
	}
	if r := ex(append(wide, "--", "no-such-command-xyz")...); r.Code != 127 {
		t.Errorf("unknown command: exit %d, want 127", r.Code)
	}
	if r := ex("__exec", "--exec", "/usr", "true"); r.Code != 2 {
		t.Errorf("missing --: exit %d, want 2", r.Code)
	}
	// Fail closed: never without rules, and never past a rule that can't
	// be set up.
	if r := ex("__exec", "--", "/bin/sh", "-c", "exit 0"); r.Code != 2 || !strings.Contains(r.Stderr, "refusing to run a script without restricting it") {
		t.Errorf("no rules: exit %d, stderr %q", r.Code, r.Stderr)
	}
	if r := ex("__exec", "--exec", "/no/such/path", "--", "/bin/sh", "-c", "exit 0"); r.Code != 126 || !strings.Contains(r.Stderr, "wasn't run") {
		t.Errorf("a rule for a missing path: exit %d, stderr %q", r.Code, r.Stderr)
	}
	if r := harness.Exec(t, t.TempDir(), os.Environ(), guardpmBin, "help"); strings.Contains(r.Stdout, "__exec") {
		t.Error("__exec must not be listed in help")
	}
}

// nodeRoot is the folder node is installed in (the parent of its bin).
func nodeRoot(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("node")
	if err != nil {
		t.Fatal(err)
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Dir(filepath.Dir(real))
}
