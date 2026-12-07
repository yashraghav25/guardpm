package cli

import (
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/internal/doctor"
)

// plan9Host fails doctor's very first check, so no other Host method is
// called (the embedded nil interface would panic if one were).
type plan9Host struct{ doctor.Host }

func (plan9Host) GOOS() string { return "plan9" }

func TestDoctorFailureIsEnvironmentError(t *testing.T) {
	saved := newDoctorHost
	t.Cleanup(func() { newDoctorHost = saved })
	newDoctorHost = func() doctor.Host { return plan9Host{} }

	code, stdout, stderr := run("doctor")
	if code != ExitEnvUsage {
		t.Errorf("exit code = %d, want %d", code, ExitEnvUsage)
	}
	if !strings.Contains(stdout, "plan9 is not supported") {
		t.Errorf("stdout = %q, want the platform failure", stdout)
	}
	if stderr != "" {
		t.Errorf("stderr = %q, want empty", stderr)
	}
}

func TestDoctorRejectsArguments(t *testing.T) {
	code, _, stderr := run("doctor", "--json")
	if code != ExitEnvUsage || !strings.Contains(stderr, "takes no arguments") {
		t.Errorf("code %d, stderr %q; want usage error", code, stderr)
	}
}
