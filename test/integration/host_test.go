//go:build integration

package integration

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// The tests in this file check the HOST, not guardpm code: they assert that
// the machine running the integration suite can do what later milestones
// need (spec D1, M3 findings). If one fails, every sandbox test after it
// would fail for an environmental reason, so this is where the message
// explains the fix. Milestone M5 (`guardpm doctor`) turns the same checks
// into a user-facing command.

// sandboxFlags are the flags both sandbox layers use (spec D6/D7, M2).
var sandboxFlags = []string{
	"--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
	"--ro-bind", "/usr", "/usr",
	"--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
	"--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
}

func bwrapArgs(extra []string, cmd ...string) []string {
	a := append(append([]string{}, sandboxFlags...), extra...)
	return append(append(a, "--"), cmd...)
}

const fixHint = `On Ubuntu 23.10+ (kernel.apparmor_restrict_unprivileged_userns=1) bwrap needs
the guardpm-bwrap AppArmor profile (spec D18). Load it once with:
  sudo install -m 0644 packaging/apparmor/guardpm-bwrap /etc/apparmor.d/guardpm-bwrap
  sudo apparmor_parser -r /etc/apparmor.d/guardpm-bwrap`

func requireBwrap(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("bwrap")
	if err != nil {
		t.Fatal("bubblewrap is not installed (apt install bubblewrap)")
	}
	return path
}

func runBwrap(t *testing.T, args ...string) {
	t.Helper()
	out, err := exec.Command("bwrap", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("bwrap %s: %v\n%s\napparmor_restrict_unprivileged_userns=%s\n\n%s",
			strings.Join(args, " "), err, out, readSysctl("kernel/apparmor_restrict_unprivileged_userns"), fixHint)
	}
}

func readSysctl(name string) string {
	b, err := os.ReadFile("/proc/sys/" + name)
	if err != nil {
		return "n/a"
	}
	return strings.TrimSpace(string(b))
}

func TestHostCanStartOneSandbox(t *testing.T) {
	requireBwrap(t)
	runBwrap(t, bwrapArgs(nil, "/usr/bin/true")...)
}

func TestHostCanNestSandboxes(t *testing.T) {
	bwrap := requireBwrap(t)
	inner := append([]string{bwrap}, bwrapArgs(nil, "/usr/bin/true")...)
	runBwrap(t, bwrapArgs(nil, inner...)...)
}

// TestHostInnerDisableUserns covers decision U2 (spec D18): with bubblewrap
// 0.8.0+ the inner sandbox gets --disable-userns; older versions lack the
// option, and guardpm must degrade with a warning instead of failing.
func TestHostInnerDisableUserns(t *testing.T) {
	bwrap := requireBwrap(t)
	v := bwrapVersion(t)
	if !atLeast(v, 0, 8) {
		t.Skipf("bubblewrap %v < 0.8.0 has no --disable-userns; guardpm runs without it and warns (spec D18, U2)", v)
	}
	inner := append([]string{bwrap}, bwrapArgs([]string{"--unshare-user", "--disable-userns"},
		"/bin/sh", "-c", "if /usr/bin/unshare -U /usr/bin/true 2>/dev/null; then echo 'script could create a user namespace'; exit 1; fi")...)
	runBwrap(t, bwrapArgs(nil, inner...)...)
}

// bwrapVersion parses "bubblewrap 0.9.0" into [0 9 0].
func bwrapVersion(t *testing.T) []int {
	t.Helper()
	out, err := exec.Command("bwrap", "--version").Output()
	if err != nil {
		t.Fatalf("bwrap --version: %v", err)
	}
	fields := strings.Fields(string(out))
	if len(fields) != 2 {
		t.Fatalf("unexpected bwrap --version output %q", out)
	}
	var v []int
	for _, p := range strings.Split(fields[1], ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			t.Fatalf("unexpected bwrap version %q", fields[1])
		}
		v = append(v, n)
	}
	return v
}

func atLeast(v []int, major, minor int) bool {
	if len(v) < 2 {
		return false
	}
	return v[0] > major || (v[0] == major && v[1] >= minor)
}
