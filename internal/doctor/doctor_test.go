package doctor

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func find(t *testing.T, rep Report, name string) Result {
	t.Helper()
	for _, r := range rep.Results {
		if r.Name == name {
			return r
		}
	}
	t.Fatalf("no %q row in report: %+v", name, rep.Results)
	return Result{}
}

func names(rep Report) []string {
	var n []string
	for _, r := range rep.Results {
		n = append(n, r.Name)
	}
	return n
}

func TestHealthyHostPassesEverything(t *testing.T) {
	rep := Check(healthyHost())
	want := []string{namePlatform, nameUser, nameProject, nameBwrap, nameUserNS, nameNested,
		nameHardening, nameLandlock, nameNode, nameNpm, nameHeaders}
	if got := names(rep); !slices.Equal(got, want) {
		t.Fatalf("rows = %v, want %v", got, want)
	}
	for _, r := range rep.Results {
		if r.Status != OK {
			t.Errorf("%s: status %v (%s), want OK", r.Name, r.Status, r.Detail)
		}
	}
	if rep.Failed() {
		t.Error("Failed() = true for a healthy host")
	}
	if d := find(t, rep, namePlatform).Detail; !strings.Contains(d, "(WSL2)") {
		t.Errorf("platform detail %q should mention WSL2", d)
	}
}

// The case that shaped spec D18: GitHub's ubuntu-24.04 runner before the
// AppArmor profile is loaded.
func TestCIRun1AppArmorRestriction(t *testing.T) {
	rep := Check(ciRun1Host())
	ns := find(t, rep, nameUserNS)
	if ns.Status != Fail {
		t.Fatalf("user namespaces: status %v, want Fail", ns.Status)
	}
	if !strings.Contains(ns.Detail, "RTM_NEWADDR") {
		t.Errorf("detail should quote bwrap's error, got %q", ns.Detail)
	}
	if !strings.Contains(ns.Cause, "apparmor_restrict_unprivileged_userns=1") {
		t.Errorf("cause should name the AppArmor restriction, got %q", ns.Cause)
	}
	if !strings.Contains(ns.Fix, "sudo guardpm setup") {
		t.Errorf("fix should be `sudo guardpm setup`, got %q", ns.Fix)
	}
	for _, name := range []string{nameNested, nameHardening} {
		if s := find(t, rep, name).Status; s != Skipped {
			t.Errorf("%s: status %v, want Skipped", name, s)
		}
	}
	if !rep.Failed() {
		t.Error("Failed() = false")
	}
}

func TestRestrictionWithProfileLoadedPasses(t *testing.T) {
	h := ciRun1Host()
	h.sandboxErr = "" // what M3 run 2 saw once guardpm-bwrap was loaded
	rep := Check(h)
	ns := find(t, rep, nameUserNS)
	if ns.Status != OK || !strings.Contains(ns.Detail, "allowed through") {
		t.Errorf("user namespaces = %+v, want OK mentioning the restriction is passed", ns)
	}
	if rep.Failed() {
		t.Errorf("Failed() = true: %+v", rep.Results)
	}
}

func TestNamespaceFailureCauses(t *testing.T) {
	const genericErr = "bwrap: No permissions to create new namespace, likely because the kernel does not allow non-privileged user namespaces."
	tests := []struct {
		name      string
		setup     func(h *fakeHost)
		wantCause string
		wantFix   string
	}{
		{
			"docker default seccomp profile",
			func(h *fakeHost) {
				h.files["/.dockerenv"] = ""
				h.files["/proc/self/status"] = "Seccomp:\t2\n"
			},
			"container (Docker) whose seccomp profile", "CLONE_NEWUSER",
		},
		{
			"seccomp filter without a container",
			func(h *fakeHost) { h.files["/proc/self/status"] = "Seccomp:\t2\n" },
			"a seccomp filter on this process", "outside",
		},
		{
			"podman, no seccomp",
			func(h *fakeHost) { h.files["/run/.containerenv"] = "" },
			"container (Podman)", "allow user namespaces",
		},
		{
			"kubernetes via cgroup",
			func(h *fakeHost) { h.files["/proc/1/cgroup"] = "0::/kubepods/besteffort/pod123\n" },
			"container (Kubernetes)", "",
		},
		{
			"user.max_user_namespaces=0",
			func(h *fakeHost) { h.files["/proc/sys/user/max_user_namespaces"] = "0\n" },
			"max_user_namespaces=0", "sysctl -w user.max_user_namespaces",
		},
		{
			"debian unprivileged_userns_clone=0",
			func(h *fakeHost) { h.files["/proc/sys/kernel/unprivileged_userns_clone"] = "0\n" },
			"unprivileged_userns_clone=0", "unprivileged_userns_clone=1",
		},
		{
			"apparmor wins over a container marker",
			func(h *fakeHost) {
				h.files["/proc/sys/kernel/apparmor_restrict_unprivileged_userns"] = "1\n"
				h.files["/.dockerenv"] = ""
			},
			"apparmor_restrict_unprivileged_userns=1", "sudo guardpm setup",
		},
		{
			"nothing explains it",
			func(*fakeHost) {},
			"not identified", "full `guardpm doctor` output",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := healthyHost()
			h.sandboxErr = genericErr
			tt.setup(h)
			ns := find(t, Check(h), nameUserNS)
			if ns.Status != Fail {
				t.Fatalf("status %v, want Fail", ns.Status)
			}
			if !strings.Contains(ns.Cause, tt.wantCause) {
				t.Errorf("cause = %q, want it to contain %q", ns.Cause, tt.wantCause)
			}
			if !strings.Contains(ns.Fix, tt.wantFix) {
				t.Errorf("fix = %q, want it to contain %q", ns.Fix, tt.wantFix)
			}
		})
	}
}

func TestOldBubblewrapDegradesWithWarning(t *testing.T) {
	h := healthyHost()
	h.bwrapVersion = "0.6.1" // Ubuntu 22.04
	rep := Check(h)
	hard := find(t, rep, nameHardening)
	if hard.Status != Warn {
		t.Fatalf("hardening: status %v, want Warn", hard.Status)
	}
	if !strings.Contains(hard.Fix, "0.8.0") {
		t.Errorf("fix should mention 0.8.0, got %q", hard.Fix)
	}
	if rep.Failed() {
		t.Error("old bubblewrap must not fail doctor (spec D18, U2)")
	}
	for _, cmd := range h.ran {
		if slices.Contains(cmd, "--disable-userns") {
			t.Errorf("must not try --disable-userns on bubblewrap 0.6.1: %v", cmd)
		}
	}
}

func TestNewBubblewrapRejectingHardeningFails(t *testing.T) {
	h := healthyHost()
	h.hardeningErr = "bwrap: --disable-userns requires --unshare-user\n"
	if s := find(t, Check(h), nameHardening).Status; s != Fail {
		t.Errorf("status %v, want Fail", s)
	}
}

func TestNestingFailureSkipsHardening(t *testing.T) {
	h := healthyHost()
	h.nestedErr = "bwrap: Creating new namespace failed: Operation not permitted\n"
	rep := Check(h)
	if s := find(t, rep, nameUserNS).Status; s != OK {
		t.Errorf("user namespaces: %v, want OK", s)
	}
	if s := find(t, rep, nameNested).Status; s != Fail {
		t.Errorf("nested: %v, want Fail", s)
	}
	if s := find(t, rep, nameHardening).Status; s != Skipped {
		t.Errorf("hardening: %v, want Skipped", s)
	}
}

func TestMissingBubblewrapSkipsSandboxChecks(t *testing.T) {
	h := healthyHost()
	delete(h.paths, "bwrap")
	rep := Check(h)
	if r := find(t, rep, nameBwrap); r.Status != Fail || !strings.Contains(r.Fix, "apt install bubblewrap") {
		t.Errorf("bubblewrap = %+v, want Fail with an install fix", r)
	}
	for _, name := range []string{nameUserNS, nameNested, nameHardening} {
		if s := find(t, rep, name).Status; s != Skipped {
			t.Errorf("%s: %v, want Skipped", name, s)
		}
	}
	// Unrelated checks still run.
	if s := find(t, rep, nameNode).Status; s != OK {
		t.Errorf("node: %v, want OK", s)
	}
}

func TestBubblewrapOutsideUsrIsMountedForNesting(t *testing.T) {
	h := healthyHost()
	h.paths["bwrap"] = "/opt/bwrap/bin/bwrap"
	Check(h)
	for _, cmd := range h.ran {
		if slices.Contains(cmd, "/usr/bin/true") && !slices.Contains(cmd, "/opt/bwrap/bin") {
			t.Errorf("sandbox start doesn't bind bwrap's folder: %v", cmd)
		}
	}
}

func TestRefusals(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(h *fakeHost)
		row     string
		wantFix string
	}{
		{"root", func(h *fakeHost) { h.euid = 0 }, nameUser, "normal user"},
		{"project on the Windows drive", func(h *fakeHost) { h.cwd = "/mnt/c/Users/dev/app" }, nameProject, "~/projects"},
		{"no landlock", func(h *fakeHost) { h.landlockErr = errors.New("landlock_create_ruleset: function not implemented") }, nameLandlock, "lsm="},
		{"windows node leaking into WSL", func(h *fakeHost) { h.links["/usr/local/bin/node"] = "/mnt/c/Program Files/nodejs/node.exe" }, nameNode, "appendWindowsPath"},
		{"windows npm leaking into WSL", func(h *fakeHost) { h.links["/usr/local/bin/npm"] = "/mnt/c/Program Files/nodejs/npm" }, nameNpm, "appendWindowsPath"},
		{"no node", func(h *fakeHost) { delete(h.paths, "node") }, nameNode, "install Node.js"},
		{"npm too old for lockfile v2", func(h *fakeHost) { h.npmVersion = "6.14.18" }, nameNpm, "upgrade to npm 11"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := healthyHost()
			tt.setup(h)
			rep := Check(h)
			r := find(t, rep, tt.row)
			if r.Status != Fail {
				t.Fatalf("%s: status %v, want Fail (%+v)", tt.row, r.Status, r)
			}
			if !strings.Contains(r.Fix, tt.wantFix) {
				t.Errorf("fix = %q, want it to contain %q", r.Fix, tt.wantFix)
			}
			if !rep.Failed() {
				t.Error("Failed() = false")
			}
		})
	}
}

func TestWarnings(t *testing.T) {
	tests := []struct {
		name  string
		setup func(h *fakeHost)
		row   string
	}{
		{"npm 10 is untested", func(h *fakeHost) { h.npmVersion = "10.9.2" }, nameNpm},
		{"node without headers", func(h *fakeHost) { delete(h.files, "/usr/local/include/node/node.h") }, nameHeaders},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := healthyHost()
			tt.setup(h)
			rep := Check(h)
			if s := find(t, rep, tt.row).Status; s != Warn {
				t.Errorf("%s: status %v, want Warn", tt.row, s)
			}
			if rep.Failed() {
				t.Error("a warning must not fail doctor")
			}
		})
	}
}

func TestNonLinuxStopsAfterPlatform(t *testing.T) {
	h := healthyHost()
	h.goos = "darwin"
	rep := Check(h)
	if len(rep.Results) != 1 || rep.Results[0].Status != Fail {
		t.Fatalf("results = %+v, want a single failed Platform row", rep.Results)
	}
	if len(h.ran) != 0 {
		t.Errorf("ran commands on a non-Linux host: %v", h.ran)
	}
}

func TestParseBwrapVersion(t *testing.T) {
	tests := []struct {
		in      string
		want    [3]int
		wantErr bool
	}{
		{"bubblewrap 0.9.0\n", [3]int{0, 9, 0}, false},
		{"bubblewrap 0.6.1", [3]int{0, 6, 1}, false},
		{"bubblewrap 0.10", [3]int{0, 10, 0}, false},
		{"bwrap version 0.9.0", [3]int{}, true},
		{"bubblewrap x.y", [3]int{}, true},
		{"", [3]int{}, true},
	}
	for _, tt := range tests {
		got, err := parseBwrapVersion(tt.in)
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("parseBwrapVersion(%q) = %v, %v; want %v, err=%v", tt.in, got, err, tt.want, tt.wantErr)
		}
	}
}
