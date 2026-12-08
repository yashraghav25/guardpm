package cli

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"github.com/yashraghav25/guardpm/internal/doctor"
	pipeline "github.com/yashraghav25/guardpm/internal/run"
)

// stubProject makes runPipeline run against an in-memory project, with
// npm replaced by npm (phase 1 is where these tests interrupt).
func stubProject(t *testing.T, npm func(stop context.Context) (int, error)) {
	t.Helper()
	dir := t.TempDir()
	savedWd, savedEnv := getwd, newRunEnv
	t.Cleanup(func() { getwd, newRunEnv = savedWd, savedEnv })
	getwd = func() (string, error) { return dir, nil }
	newRunEnv = func(d string) pipeline.Env {
		e := pipeline.System(d)
		e.FS = func() fs.FS {
			return fstest.MapFS{
				"package.json":      {Data: []byte(`{"name":"app"}`)},
				"package-lock.json": {Data: []byte(`{"lockfileVersion":3,"packages":{"":{}}}`)},
			}
		}
		e.Doctor = func() doctor.Report { return doctor.Report{} }
		e.Npm = func(stop context.Context, _, _ []string, _, _ io.Writer) (int, error) { return npm(stop) }
		return e
	}
}

// The M27 review focus: a signal mid-run stops what runs (npm sees its
// context end), and guardpm exits 128+signal, having reported it.
func TestASignalStopsTheRun(t *testing.T) {
	for _, tt := range []struct {
		sig  syscall.Signal
		code int
		name string
	}{
		{syscall.SIGINT, 130, "interrupted by SIGINT (Ctrl-C)"},
		{syscall.SIGTERM, 143, "interrupted by SIGTERM"},
	} {
		t.Run(tt.sig.String(), func(t *testing.T) {
			stopped := false
			stubProject(t, func(stop context.Context) (int, error) {
				syscall.Kill(os.Getpid(), tt.sig) // the user presses Ctrl-C while npm runs
				select {
				case <-stop.Done():
					stopped = true
					return -1, nil
				case <-time.After(10 * time.Second):
					return 0, nil
				}
			})
			var out, errb strings.Builder
			code := runCI(nil, &out, &errb)
			if code != tt.code || !stopped {
				t.Fatalf("exit %d (want %d), npm stopped %v\n%s\n%s", code, tt.code, stopped, out.String(), errb.String())
			}
			for _, want := range []string{tt.name + ": stopping everything it started", fmt.Sprintf("INTERRUPTED (exit %d)", tt.code)} {
				if !strings.Contains(errb.String()+out.String(), want) {
					t.Errorf("missing %q:\n%s\n%s", want, out.String(), errb.String())
				}
			}
		})
	}
}

// A second signal quits at once, without waiting for the clean-up.
func TestASecondSignalQuitsAtOnce(t *testing.T) {
	exited := make(chan int, 1)
	saved := exit
	t.Cleanup(func() { exit = saved })
	exit = func(code int) { exited <- code }
	release := make(chan struct{})
	stubProject(t, func(stop context.Context) (int, error) {
		syscall.Kill(os.Getpid(), syscall.SIGINT)
		<-stop.Done()
		syscall.Kill(os.Getpid(), syscall.SIGTERM) // impatient: the clean-up hasn't finished
		select {
		case <-release:
		case <-time.After(10 * time.Second):
		}
		return -1, nil
	})
	go func() {
		var out, errb strings.Builder
		runCI(nil, &out, &errb)
	}()
	select {
	case code := <-exited:
		if code != 143 {
			t.Errorf("exit %d, want 143", code)
		}
	case <-time.After(10 * time.Second):
		t.Error("a second signal didn't quit")
	}
	close(release)
}

// Outside a run, signals are left alone.
func TestSignalsAreReleasedAfterTheRun(t *testing.T) {
	stubProject(t, func(context.Context) (int, error) { return 1, nil })
	var out, errb strings.Builder
	if code := runCI(nil, &out, &errb); code != ExitEnvUsage {
		t.Fatalf("exit %d\n%s", code, errb.String())
	}
	ctx, stop := interruptible(io.Discard, "ci")
	stop()
	if ctx.Err() == nil {
		t.Error("stop didn't end the context")
	}
}
