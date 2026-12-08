//go:build integration

package integration

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/yashraghav25/guardpm/test/harness"
)

// Milestone M27: many scripts at once, interrupts, and a run folder that
// can't be made or written.

// shortTemp is a TMPDIR of guardpm's own for one test: short, since the
// proxy sockets live under it (paths under 108 bytes), and empty, so a run
// folder left behind shows.
func shortTemp(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "gr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// assertNoRunFolder: guardpm's run folder is gone. (npm itself leaves its
// node-compile-cache in TMPDIR, as it does for any npm command.)
func assertNoRunFolder(t *testing.T, dir string) {
	t.Helper()
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "guardpm-run-") {
			t.Errorf("guardpm's run folder was left behind: %s", filepath.Join(dir, e.Name()))
		}
	}
}

func assertNothingRunning(t *testing.T, pattern string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		out, _ := exec.Command("pgrep", "-f", pattern).Output()
		if len(out) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Errorf("still running (%s): pids %s", pattern, out)
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// 20 scripted packages, more than npm runs at once (M1 saw 10): each one's
// log entries, socket and decoys stay its own.
func TestManyScriptsAtOnce(t *testing.T) {
	b, _, _ := newBuilder(t)
	var deps []string
	for i := 1; i <= 20; i++ {
		name := fmt.Sprintf("stress-%02d", i)
		script := "node probe.js postinstall sleep 1500 writeOwn"
		switch i {
		case 7:
			script += " readHome .npmrc" // a warning, for this one only
		case 13:
			script += " contactHost unlisted.guardpm.test" // refused, for this one only
		}
		b.Generate(name, map[string]string{"postinstall": script})
		deps = append(deps, name)
	}
	proj := b.Project(harness.ProjectSpec{Deps: deps})
	tmp := shortTemp(t)
	start := time.Now()
	r := b.Guardpm(guardpmBin, proj, []string{"TMPDIR=" + tmp}, "ci", "--json", "report.json")
	t.Logf("guardpm ci took %s\n%s\n%s", time.Since(start).Round(time.Millisecond), r.Stdout, r.Stderr)
	if r.Code != 1 {
		t.Fatalf("exit %d, want 1 (stress-13's refused connection)", r.Code)
	}
	assertNoRunFolder(t, tmp)

	data, err := os.ReadFile(filepath.Join(proj, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rep struct {
		Packages []struct {
			Name, Verdict string
			DeniedHosts   []string `json:"deniedHosts"`
			DurationMs    int64    `json:"durationMs"`
		} `json:"packages"`
		Warnings     []struct{ Package, Message string } `json:"warnings"`
		Completeness struct {
			Passed            bool
			Scripts, Packages int
		} `json:"completeness"`
	}
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Packages) != 20 || !rep.Completeness.Passed || rep.Completeness.Scripts != 20 || rep.Completeness.Packages != 20 {
		t.Fatalf("%d packages, completeness %+v", len(rep.Packages), rep.Completeness)
	}
	for _, p := range rep.Packages {
		want, hosts := "pinned", 0
		if p.Name == "stress-13" {
			want, hosts = "needs-approval", 1
		}
		if p.Verdict != want || len(p.DeniedHosts) != hosts || p.DurationMs < 1500 {
			t.Errorf("%s: %s, denied %v, %d ms; want %s with %d denied host(s)", p.Name, p.Verdict, p.DeniedHosts, p.DurationMs, want, hosts)
		}
	}
	if len(rep.Warnings) != 1 || rep.Warnings[0].Package != "stress-07@1.0.0" || !strings.Contains(rep.Warnings[0].Message, "~/.npmrc") {
		t.Errorf("warnings %+v, want one: stress-07's ~/.npmrc", rep.Warnings)
	}
	markers := harness.ReadMarkers(t, proj)
	for _, name := range deps {
		m, ok := markers[harness.MarkerKey(name, "1.0.0", "postinstall")]
		if a, _ := m.Find("writeOwn"); !ok || !m.Completed || !a.OK {
			t.Errorf("%s: marker %+v", name, m)
		}
	}
}

// running is a guardpm run in the background, in its own process group,
// like a command a terminal runs.
type running struct {
	cmd         *exec.Cmd
	stdout, err bytes.Buffer
	done        chan struct{}
}

func startGuardpm(t *testing.T, b *harness.Builder, proj, tmp string, args ...string) *running {
	t.Helper()
	r := &running{done: make(chan struct{})}
	r.cmd = exec.Command(guardpmBin, args...)
	r.cmd.Dir = proj
	r.cmd.Env = b.Env("TMPDIR="+tmp, "GUARDPM_TEST_HOSTS="+b.TestHosts())
	r.cmd.Stdout, r.cmd.Stderr = &r.stdout, &r.err
	r.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := r.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { r.cmd.Wait(); close(r.done) }()
	t.Cleanup(func() {
		syscall.Kill(-r.cmd.Process.Pid, syscall.SIGKILL)
		<-r.done
	})
	return r
}

// waitUntil polls until pattern runs (pgrep -f).
func (r *running) waitUntil(t *testing.T, pattern string) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if out, _ := exec.Command("pgrep", "-f", pattern).Output(); len(out) > 0 {
			return
		}
		select {
		case <-r.done:
			t.Fatalf("guardpm ended before %q ran\n%s\n%s", pattern, r.stdout.String(), r.err.String())
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Fatalf("%q never ran", pattern)
}

func (r *running) wait(t *testing.T) int {
	t.Helper()
	select {
	case <-r.done:
		return r.cmd.ProcessState.ExitCode()
	case <-time.After(30 * time.Second):
		t.Fatalf("guardpm didn't end after the signal\n%s\n%s", r.stdout.String(), r.err.String())
		return -1
	}
}

// The M27 review focus, end to end: an interrupt while scripts run stops
// them all, leaves nothing running and no run folder, writes nothing, and
// exits 128+signal. Ctrl-C reaches a terminal's whole process group;
// SIGTERM (a CI runner, systemd) only guardpm.
func TestInterruptWhileScriptsRun(t *testing.T) {
	for _, tt := range []struct {
		name  string
		group bool
		sig   syscall.Signal
		code  int
	}{
		{"Ctrl-C to the process group", true, syscall.SIGINT, 130},
		{"SIGTERM to guardpm alone", false, syscall.SIGTERM, 143},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b, _, _ := newBuilder(t)
			proj := b.Project(harness.ProjectSpec{Deps: []string{"exceeds-timeout", "writes-own-dir"}})
			tmp := shortTemp(t)
			r := startGuardpm(t, b, proj, tmp, "ci")
			r.waitUntil(t, "probe.js postinstall sleep 3600000")
			pid := r.cmd.Process.Pid
			if tt.group {
				pid = -pid
			}
			if err := syscall.Kill(pid, tt.sig); err != nil {
				t.Fatal(err)
			}
			code := r.wait(t)
			t.Logf("stdout:\n%s\nstderr:\n%s", r.stdout.String(), r.err.String())
			if code != tt.code {
				t.Errorf("exit %d, want %d", code, tt.code)
			}
			mustContain(t, r.stdout.String(), fmt.Sprintf("Result: INTERRUPTED (exit %d).", tt.code), "nothing was pinned, and guardpm's run folder was removed")
			mustContain(t, r.err.String(), "stopping everything it started")
			assertNothingRunning(t, "node probe.js")
			assertNoRunFolder(t, tmp)
			if pol := harness.Policy(t, proj); pol != nil {
				t.Errorf("a policy was written:\n%s", pol)
			}
		})
	}
}

// An interrupt while the project's own scripts run (on the host, under
// npm) stops them too: npm and everything it started, not npm alone.
func TestInterruptWhileTheProjectsScriptsRun(t *testing.T) {
	b, _, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{
		Deps:        []string{"writes-own-dir"},
		RootScripts: map[string]string{"postinstall": `node -e "setTimeout(() => {}, 600000)" guardpm-root-sleeper`},
	})
	r := startGuardpm(t, b, proj, shortTemp(t), "ci")
	r.waitUntil(t, "guardpm-root-sleeper")
	syscall.Kill(r.cmd.Process.Pid, syscall.SIGTERM)
	if code := r.wait(t); code != 143 {
		t.Errorf("exit %d, want 143\n%s\n%s", code, r.stdout.String(), r.err.String())
	}
	mustContain(t, r.stdout.String(), "Result: INTERRUPTED (exit 143).", "Your project's own postinstall was stopped")
	assertNothingRunning(t, "guardpm-root-sleeper")
}

// A run folder that can't be made: a clear error, before anything runs.
func TestRunFolderThatCantBeMade(t *testing.T) {
	b, _, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{Deps: []string{"writes-own-dir"}})
	locked := shortTemp(t)
	if err := os.Chmod(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o700) })
	for _, tmp := range []string{filepath.Join(locked, "missing"), locked} {
		r := b.Guardpm(guardpmBin, proj, []string{"TMPDIR=" + tmp}, "ci")
		if r.Code != 2 {
			t.Errorf("TMPDIR=%s: exit %d, want 2\n%s", tmp, r.Code, r.Stderr)
		}
		mustContain(t, r.Stderr, "guardpm makes a private folder for each run under "+tmp+", and couldn't",
			"Make sure that folder exists and you can write to it, or point TMPDIR at another one.")
	}
}

// A full disk: a tmpfs one page big (where sudo can mount one, as on CI).
func TestRunFolderOnAFullDisk(t *testing.T) {
	if err := exec.Command("sudo", "-n", "true").Run(); err != nil {
		t.Skip("needs passwordless sudo to mount a tiny tmpfs")
	}
	b, _, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{Deps: []string{"writes-own-dir"}})
	full := shortTemp(t)
	opts := fmt.Sprintf("size=4k,uid=%d,gid=%d,mode=0700", os.Getuid(), os.Getgid())
	if out, err := exec.Command("sudo", "-n", "mount", "-t", "tmpfs", "-o", opts, "tmpfs", full).CombinedOutput(); err != nil {
		t.Skipf("can't mount a tmpfs: %v %s", err, out)
	}
	t.Cleanup(func() { exec.Command("sudo", "-n", "umount", full).Run() })
	r := b.Guardpm(guardpmBin, proj, []string{"TMPDIR=" + full}, "ci")
	if r.Code != 2 {
		t.Fatalf("exit %d, want 2\n%s\n%s", r.Code, r.Stdout, r.Stderr)
	}
	mustContain(t, r.Stderr, "the disk holding "+full+" is full", "Free some space there, or point TMPDIR at a folder on another disk.")
	assertNoRunFolder(t, full)
}
