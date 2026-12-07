//go:build integration

package integration

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/internal/policy"
	"github.com/yashraghav25/guardpm/test/harness"
)

// guardpm ci --plan (milestone M7) against real fixture projects: it reads
// the lockfile, runs nothing and contacts nobody.

func TestCIPlanBeforeAndAfterFetch(t *testing.T) {
	b, srv, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{Deps: projectDeps(t), Optional: []string{"optional-fails"}})

	// Before anything is installed: only the lockfile's hasInstallScript is known.
	r := b.Guardpm(guardpmBin, proj, nil, "ci", "--plan")
	if r.Code != 0 {
		t.Fatalf("exit %d\n%s", r.Code, r.Stderr)
	}
	flagged, gypOnly := 0, 0
	for _, f := range harness.Fixtures(t) {
		if f.Dir == "upgrade-target-1.0.1" {
			continue
		}
		label := f.Name + "@" + f.Version
		switch {
		case f.InstallScripts():
			flagged++
			if !strings.Contains(r.Stdout, label) {
				t.Errorf("before fetch: %s has install scripts but isn't listed", label)
			}
		case f.HasGyp:
			gypOnly++
			if strings.Contains(r.Stdout, label) {
				t.Errorf("before fetch: %s is binding.gyp-only, which the lockfile can't reveal", label)
			}
		default:
			if strings.Contains(r.Stdout, "  "+label) {
				t.Errorf("%s has no install scripts but is listed", label)
			}
		}
	}
	mustContain(t, r.Stdout,
		fmt.Sprintf("%d with install scripts.", flagged),
		"node_modules isn't installed",
	)
	if _, err := os.Stat(filepath.Join(proj, "node_modules")); !os.IsNotExist(err) {
		t.Errorf("--plan created node_modules (stat: %v)", err)
	}

	// After a scripts-free fetch, the binding.gyp rule applies (spec D4).
	if r := b.Npm(proj, "ci", "--ignore-scripts"); r.Code != 0 {
		t.Fatalf("npm ci --ignore-scripts: exit %d\n%s", r.Code, r.Stderr)
	}
	r = b.Guardpm(guardpmBin, proj, nil, "ci", "--plan")
	if r.Code != 0 {
		t.Fatalf("exit %d\n%s", r.Code, r.Stderr)
	}
	mustContain(t, r.Stdout,
		fmt.Sprintf("%d with install scripts.", flagged+gypOnly),
		"native-addon@1.0.0",
		"binding.gyp only; not flagged in the lockfile",
		"install (node-gyp rebuild), postinstall", // native-addon-with-postinstall
		"optional", // optional-fails
	)
	if strings.Contains(r.Stdout, "Note:") {
		t.Errorf("unexpected note after a clean fetch:\n%s", r.Stdout)
	}

	if m := harness.ReadMarkers(t, proj); len(m) != 0 {
		t.Errorf("--plan ran scripts: %s", harness.Keys(m))
	}
	if reqs := srv.Requests(); len(reqs) != 0 {
		t.Errorf("--plan contacted the test server: %+v", reqs)
	}
}

func TestCIPlanHonoursNpmDenialsAndRootScripts(t *testing.T) {
	b, _, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{
		Deps:         []string{"writes-own-dir", "slow-script"},
		AllowScripts: map[string]any{"slow-script": false, "writes-own-dir": true},
		RootScripts:  map[string]string{"postinstall": "node probe.js postinstall touch", "test": "true"},
	})
	r := b.Guardpm(guardpmBin, proj, nil, "ci", "--plan")
	if r.Code != 0 {
		t.Fatalf("exit %d\n%s", r.Code, r.Stderr)
	}
	run, skipped, _ := strings.Cut(r.Stdout, "Skipped")
	if !strings.Contains(run, "writes-own-dir@1.0.0") || strings.Contains(run, "slow-script@1.0.0") {
		t.Errorf("only writes-own-dir should be in the run list:\n%s", r.Stdout)
	}
	mustContain(t, skipped, "allowScripts denies them", "slow-script@1.0.0")
	mustContain(t, r.Stdout, "Your project's own scripts, run unsandboxed after the dependencies (spec D3): postinstall")
}

func TestCIPlanRefusesOutOfScopeProjects(t *testing.T) {
	b, _, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{Deps: []string{"writes-own-dir"}})

	if err := os.Remove(filepath.Join(proj, "package-lock.json")); err != nil {
		t.Fatal(err)
	}
	r := b.Guardpm(guardpmBin, proj, nil, "ci", "--plan")
	if r.Code != 2 || !strings.Contains(r.Stderr, "no package-lock.json") {
		t.Errorf("no lockfile: exit %d, stderr %q", r.Code, r.Stderr)
	}

	// A file: folder dependency (npm records a link).
	os.MkdirAll(filepath.Join(proj, "local"), 0o755)
	os.WriteFile(filepath.Join(proj, "local", "package.json"), []byte(`{"name":"local","version":"1.0.0"}`), 0o644)
	os.WriteFile(filepath.Join(proj, "package.json"), []byte(`{"name":"fixture-project","version":"0.0.0","dependencies":{"local":"file:./local"}}`), 0o644)
	if r := b.Npm(proj, "install", "--package-lock-only", "--ignore-scripts"); r.Code != 0 {
		t.Fatalf("lockfile: %s", r.Stderr)
	}
	r = b.Guardpm(guardpmBin, proj, nil, "ci", "--plan")
	if r.Code != 2 || !strings.Contains(r.Stderr, "is a link to the folder") {
		t.Errorf("file: folder: exit %d, stderr %q", r.Code, r.Stderr)
	}
}

// lockIntegrity reads a package's integrity from a project's lockfile.
func lockIntegrity(t *testing.T, proj, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(proj, "package-lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	var lock struct {
		Packages map[string]struct {
			Integrity string `json:"integrity"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		t.Fatal(err)
	}
	i := lock.Packages["node_modules/"+name].Integrity
	if i == "" {
		t.Fatalf("no integrity for %s", name)
	}
	return i
}

// The hijacked-upgrade case from benchmark A9, through the real CLI: the
// policy approves upgrade-target@1.0.0; the project now has 1.0.1.
func TestCIPlanShowsStatusesFromThePolicy(t *testing.T) {
	b, _, _ := newBuilder(t)
	old := b.Project(harness.ProjectSpec{Deps: []string{"upgrade-target-1.0.0", "writes-own-dir"}})

	pol := policy.New()
	pol.AddPin("upgrade-target", policy.Pin{Version: "1.0.0", Integrity: lockIntegrity(t, old, "upgrade-target")})
	pol.Grant("upgrade-target", policy.Permissions{Network: []string{"downloads.guardpm.test"}})
	pol.AddPin("writes-own-dir", policy.Pin{Version: "1.0.0", Integrity: lockIntegrity(t, old, "writes-own-dir")})

	proj := b.Project(harness.ProjectSpec{Deps: []string{"upgrade-target-1.0.1", "writes-own-dir", "slow-script"}})
	if err := policy.WriteFile(proj, pol); err != nil {
		t.Fatal(err)
	}
	r := b.Guardpm(guardpmBin, proj, nil, "ci", "--plan")
	if r.Code != 0 {
		t.Fatalf("exit %d\n%s", r.Code, r.Stderr)
	}
	t.Logf("plan:\n%s", r.Stdout)

	line := func(label string) string {
		for _, l := range strings.Split(r.Stdout, "\n") {
			if strings.Contains(l, label) {
				return l
			}
		}
		t.Fatalf("no line for %s", label)
		return ""
	}
	mustContain(t, line("upgrade-target@1.0.1"), "changed from 1.0.0", "network: downloads.guardpm.test")
	mustContain(t, line("writes-own-dir@1.0.0"), "approved", "none")
	mustContain(t, line("slow-script@1.0.0"), "new", "none")
	mustContain(t, r.Stdout,
		"guardpm.policy.json: 2 packages approved.",
		"(1 approved, 1 changed, 1 new)",
		"gets all of these combined (spec D3): network: downloads.guardpm.test",
	)

	// --plan never writes the policy.
	after, _, err := policy.ReadFile(proj)
	if err != nil || !policy.Equal(after, pol) {
		t.Errorf("--plan changed the policy (err %v)", err)
	}
}

func mustContain(t *testing.T, s string, subs ...string) {
	t.Helper()
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			t.Errorf("output doesn't contain %q:\n%s", sub, s)
		}
	}
}
