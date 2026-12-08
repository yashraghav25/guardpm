package run

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/yashraghav25/guardpm/internal/sandbox"
)

// M27: interrupts, in every phase that runs something. The review focus:
// whatever runs is stopped, nothing is written, the run folder goes (f.run
// checks that for every test), and the exit code says which signal.

func interruptible(f *fakeEnv, sig syscall.Signal) func() {
	ctx, cancel := context.WithCancelCause(context.Background())
	f.interrupt = ctx
	return func() { cancel(Interruption{Signal: sig}) }
}

// Ctrl-C while npm fetches: npm is stopped, nothing else starts.
func TestInterruptWhileFetching(t *testing.T) {
	f := newFake()
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"})
	interrupt := interruptible(f, syscall.SIGINT)
	f.duringNpm = func(stop context.Context, args []string) (int, bool) {
		interrupt()
		<-stop.Done() // npm is told to stop
		return -1, true
	}
	o, out, _ := f.run(t)
	if o != Interrupted || ExitCode(o, f.interrupt) != 130 || len(f.outers) != 0 || len(f.written) != 0 {
		t.Fatalf("outcome %v (exit %d), outer started %d times, %d policies written\n%s", o, ExitCode(o, f.interrupt), len(f.outers), len(f.written), out)
	}
	mustContain(t, out, "Result: INTERRUPTED (exit 130).", "Stopped: interrupted by SIGINT (Ctrl-C).", "npm was stopped while it fetched")
}

// SIGTERM while scripts run: the sandbox is killed, nothing is pinned, and
// the run folder is removed (f.run checks).
func TestInterruptWhileScriptsRun(t *testing.T) {
	f := newFake()
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"})
	setRootScripts(f, map[string]string{"postinstall": "z"})
	interrupt := interruptible(f, syscall.SIGTERM)
	f.during = func(sandbox.Outer) { interrupt() }
	o, out, _ := f.run(t)
	if o != Interrupted || ExitCode(o, f.interrupt) != 143 {
		t.Fatalf("outcome %v, exit %d\n%s", o, ExitCode(o, f.interrupt), out)
	}
	if !f.stopped {
		t.Error("the outer sandbox wasn't stopped")
	}
	if len(f.written) != 0 || len(f.calls) != 1 {
		t.Errorf("%d policies written, npm called %d times: nothing may follow an interrupt", len(f.written), len(f.calls))
	}
	mustContain(t, out, "Result: INTERRUPTED (exit 143).", "Stopped: interrupted by SIGTERM.",
		"Every install script was stopped with its sandbox, nothing was pinned, and guardpm's run folder was removed.",
		"Your project's own scripts (postinstall) were NOT run")
}

// Ctrl-C during the project's own scripts: npm (and what it started) is
// stopped, and the rest of them don't run.
func TestInterruptWhileTheProjectsScriptsRun(t *testing.T) {
	f := newFake()
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"})
	setRootScripts(f, map[string]string{"preinstall": "x", "postinstall": "z"})
	interrupt := interruptible(f, syscall.SIGINT)
	f.duringNpm = func(stop context.Context, args []string) (int, bool) {
		if args[0] != "run-script" || args[1] != "preinstall" {
			return 0, false
		}
		interrupt()
		<-stop.Done()
		return -1, true
	}
	o, out, _ := f.run(t)
	if o != Interrupted || len(rootCallArgs(f)) != 1 {
		t.Fatalf("outcome %v, root calls %v\n%s", o, rootCallArgs(f), out)
	}
	mustContain(t, out, "Result: INTERRUPTED (exit 130).", "Your project's own preinstall was stopped",
		"preinstall failed (see its output above), so postinstall didn't run")
}

// The run folder can't be made, or the disk is full: say so, and what to do.
func TestRunFolderProblems(t *testing.T) {
	f := newFake()
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"})
	missing := filepath.Join(t.TempDir(), "gone")
	env := f.env()
	env.TempDir = missing
	var out, errb strings.Builder
	if o := CI(env, &out, &errb); o != EnvError {
		t.Fatalf("outcome %v", o)
	}
	mustContain(t, errb.String(), "guardpm makes a private folder for each run under "+missing+", and couldn't",
		"Make sure that folder exists and you can write to it, or point TMPDIR at another one.")

	for _, tt := range []struct {
		err  error
		want string
	}{
		{&fs.PathError{Op: "write", Path: "/tmp/x/plan.json", Err: syscall.ENOSPC}, "the disk holding /tmp/x is full (write /tmp/x/plan.json: no space left on device). Free some space there, or point TMPDIR at a folder on another disk."},
		{fmt.Errorf("planting: %w", &os.LinkError{Op: "rename", Err: syscall.EDQUOT}), "the disk holding /tmp/x is full"},
		{&fs.PathError{Op: "mkdir", Path: "/tmp/x/guardpm-run-1", Err: syscall.EACCES}, "guardpm makes a private folder for each run under /tmp/x, and couldn't"},
		{&fs.PathError{Op: "mkdir", Path: "/tmp/x/guardpm-run-1", Err: syscall.EROFS}, "guardpm makes a private folder for each run under /tmp/x, and couldn't"},
		{errors.New("something else"), "guardpm's run folder under /tmp/x: something else"},
	} {
		if got := runFolderProblem("/tmp/x", tt.err); !strings.Contains(got, tt.want) {
			t.Errorf("runFolderProblem(%v) = %q, want %q", tt.err, got, tt.want)
		}
	}
}
