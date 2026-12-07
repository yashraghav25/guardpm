//go:build integration

package integration

import (
	"strings"
	"testing"
)

// The integration hosts (WSL2 for development, GitHub's ubuntu-24.04 with the
// AppArmor profile, ubuntu-22.04) are all supported machines, so doctor must
// pass on them: warnings allowed, failures not.
func TestDoctorPassesOnThisHost(t *testing.T) {
	r := guardpm(t, "doctor")
	t.Logf("guardpm doctor output:\n%s", r.stdout)
	if r.code != 0 {
		t.Fatalf("exit %d, want 0; stderr: %s", r.code, r.stderr)
	}
	if strings.Contains(r.stdout, "❌") {
		t.Errorf("a check failed on a supported host")
	}
	for _, row := range []string{"User namespaces", "Nested sandbox", "Landlock", "Node.js", "npm"} {
		if !strings.Contains(r.stdout, "✅ "+row) {
			t.Errorf("%q is not ✅", row)
		}
	}
}

// doctor's verdict on bubblewrap must agree with what the host tests in
// host_test.go find for themselves.
func TestDoctorHardeningMatchesBubblewrapVersion(t *testing.T) {
	r := guardpm(t, "doctor")
	v := bwrapVersion(t)
	switch hasHardening := atLeast(v, 0, 8); {
	case hasHardening && !strings.Contains(r.stdout, "✅ Inner hardening"):
		t.Errorf("bubblewrap %v supports --disable-userns, but doctor doesn't report it as ✅", v)
	case !hasHardening && !strings.Contains(r.stdout, "⚠️  Inner hardening"):
		t.Errorf("bubblewrap %v lacks --disable-userns, but doctor doesn't warn (spec D18, U2)", v)
	}
}
