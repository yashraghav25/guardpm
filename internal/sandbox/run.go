package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Result of running a sandbox.
type Result struct {
	ExitCode int
	TimedOut bool // killed at the timeout; ExitCode is then -1
	Stopped  bool // killed because the caller's context ended (a hard block, M22); ExitCode is then -1
	Duration time.Duration
}

// killGrace is how long Run waits for output to drain after killing bwrap.
const killGrace = 2 * time.Second

// Run starts bwrap with args and waits, killing it if it runs longer than
// timeout, or as soon as stop ends (the kill switch, spec D10). Killing
// bwrap ends everything inside: --die-with-parent plus the sandbox's own PID
// namespace take every process with it, detached ones included (verified in
// M2 P7). An error means bwrap couldn't be started.
func Run(stop context.Context, bwrap string, args []string, timeout time.Duration, stdout, stderr io.Writer) (Result, error) {
	return RunReported(stop, bwrap, args, timeout, stdout, stderr, nil)
}

// maxReport bounds what's read of a sandbox's report.
const maxReport = 1 << 20

// RunReported is Run for an Inner with Report set: what its watcher writes
// goes to report.
func RunReported(stop context.Context, bwrap string, args []string, timeout time.Duration, stdout, stderr, report io.Writer) (Result, error) {
	ctx, cancel := context.WithTimeout(stop, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bwrap, args...)
	cmd.Env = []string{} // bwrap itself needs nothing; the sandbox gets --setenv only
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = killGrace

	start := time.Now()
	var err error
	if report == nil {
		err = cmd.Run()
	} else {
		err = runWithReport(cmd, report)
	}
	r := Result{Duration: time.Since(start)}
	var exitErr *exec.ExitError
	switch {
	case stop.Err() != nil:
		r.Stopped, r.ExitCode = true, -1
	case ctx.Err() == context.DeadlineExceeded:
		r.TimedOut, r.ExitCode = true, -1
	case err == nil:
	case errors.As(err, &exitErr):
		r.ExitCode = exitErr.ExitCode()
	default:
		return r, fmt.Errorf("starting %s: %w", bwrap, err)
	}
	return r, nil
}

func runWithReport(cmd *exec.Cmd, report io.Writer) error {
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer r.Close()
	cmd.ExtraFiles = []*os.File{w}
	err = cmd.Start()
	w.Close()
	if err != nil {
		return err
	}
	read := make(chan struct{})
	go func() {
		defer close(read)
		io.Copy(report, io.LimitReader(r, maxReport))
		io.Copy(io.Discard, r)
	}()
	err = cmd.Wait()
	select {
	case <-read:
	case <-time.After(killGrace):
		r.Close()
		<-read
	}
	return err
}

// Version is a bubblewrap version.
type Version [3]int

// MinHardening is the first bubblewrap with --disable-userns (spec D18, U2).
var MinHardening = Version{0, 8, 0}

func (v Version) String() string { return fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2]) }

// AtLeast reports whether v >= min.
func (v Version) AtLeast(min Version) bool {
	for i := range v {
		if v[i] != min[i] {
			return v[i] > min[i]
		}
	}
	return true
}

// ParseVersion parses `bwrap --version` output ("bubblewrap 0.9.0").
func ParseVersion(out string) (Version, error) {
	var v Version
	fields := strings.Fields(out)
	if len(fields) != 2 || fields[0] != "bubblewrap" {
		return v, fmt.Errorf("unrecognised `bwrap --version` output %q", strings.TrimSpace(out))
	}
	parts := strings.Split(fields[1], ".")
	if len(parts) < 2 || len(parts) > 3 {
		return v, fmt.Errorf("unrecognised bubblewrap version %q", fields[1])
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return v, fmt.Errorf("unrecognised bubblewrap version %q", fields[1])
		}
		v[i] = n
	}
	return v, nil
}

// BwrapVersion runs `bwrap --version`.
func BwrapVersion(bwrap string) (Version, error) {
	out, err := exec.Command(bwrap, "--version").Output()
	if err != nil {
		return Version{}, fmt.Errorf("%s --version: %w", bwrap, err)
	}
	return ParseVersion(string(out))
}
