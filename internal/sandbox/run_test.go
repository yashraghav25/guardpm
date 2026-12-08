package sandbox

import (
	"context"
	"io"
	"testing"
	"time"
)

// Run is exercised with sleep standing in for bwrap: what matters here is
// how it stops, not what runs.

// The kill switch (M22): ending stop kills at once, reported as Stopped,
// not as a timeout or a failure of its own.
func TestRunStopsWhenTheCallerSaysSo(t *testing.T) {
	stop, kill := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, kill)
	r, err := Run(stop, "/bin/sleep", []string{"30"}, time.Hour, io.Discard, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Stopped || r.TimedOut || r.ExitCode != -1 {
		t.Errorf("result %+v, want Stopped with exit code -1", r)
	}
	if r.Duration > 5*time.Second {
		t.Errorf("took %s to stop", r.Duration)
	}
}

func TestRunTimesOut(t *testing.T) {
	r, err := Run(context.Background(), "/bin/sleep", []string{"30"}, 100*time.Millisecond, io.Discard, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !r.TimedOut || r.Stopped || r.ExitCode != -1 {
		t.Errorf("result %+v, want TimedOut", r)
	}
}

func TestRunReportsTheExitCode(t *testing.T) {
	r, err := Run(context.Background(), "/bin/sh", []string{"-c", "exit 3"}, time.Minute, io.Discard, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if r.ExitCode != 3 || r.TimedOut || r.Stopped {
		t.Errorf("result %+v", r)
	}
}
