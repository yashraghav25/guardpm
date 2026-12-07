package cli

import (
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/internal/setup"
)

// darwinSystem fails setup's very first check, so no other System method is
// called (the embedded nil interface would panic if one were).
type darwinSystem struct{ setup.System }

func (darwinSystem) GOOS() string { return "darwin" }

func TestSetupErrorIsEnvironmentError(t *testing.T) {
	saved := newSetupSystem
	t.Cleanup(func() { newSetupSystem = saved })
	newSetupSystem = func() setup.System { return darwinSystem{} }

	code, _, stderr := run("setup")
	if code != ExitEnvUsage {
		t.Errorf("exit code = %d, want %d", code, ExitEnvUsage)
	}
	if !strings.HasPrefix(stderr, "guardpm setup: ") || !strings.Contains(stderr, "Linux only") {
		t.Errorf("stderr = %q", stderr)
	}
}

func TestSetupRejectsUnknownArguments(t *testing.T) {
	for _, args := range [][]string{{"setup", "--force"}, {"setup", "/etc/passwd"}} {
		code, _, stderr := run(args...)
		if code != ExitEnvUsage || !strings.Contains(stderr, "unknown argument") {
			t.Errorf("%v: code %d, stderr %q; want usage error", args, code, stderr)
		}
	}
}
