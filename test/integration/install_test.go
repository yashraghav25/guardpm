//go:build integration

package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/test/harness"
)

// M26, end to end: `guardpm install <pkg>` adds it with no package code
// running, then runs every install script as ci does. A package that
// passes with no permissions is pinned at once; one that doesn't needs
// approval, and the install fails.
func TestInstallAddsScriptedPackages(t *testing.T) {
	b, _, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{Deps: []string{"writes-own-dir"}})

	// A benign one: pinned automatically.
	r := b.Guardpm(guardpmBin, proj, nil, "install", b.Pack("slow-script"))
	t.Logf("stdout:\n%s\nstderr:\n%s", r.Stdout, r.Stderr)
	if r.Code != 0 {
		t.Fatalf("exit %d, want 0", r.Code)
	}
	mustContain(t, r.Stdout,
		"guardpm install: adding "+b.Pack("slow-script")+" with `npm install --ignore-scripts -- "+b.Pack("slow-script")+"` (no package code runs)",
		"guardpm install report",
		"slow-script@1.0.0 new none passed → pinned",
		"pinned slow-script@1.0.0, writes-own-dir@1.0.0")
	pkg, _ := os.ReadFile(filepath.Join(proj, "package.json"))
	if !strings.Contains(string(pkg), `"slow-script"`) {
		t.Errorf("slow-script isn't in package.json:\n%s", pkg)
	}
	// It ran in its sandbox, once: its marker says so.
	if _, ok := harness.ReadMarkers(t, proj)[harness.MarkerKey("slow-script", "1.0.0", "postinstall")]; !ok {
		t.Error("slow-script's postinstall didn't run")
	}

	// One that wants the network: needs approval, nothing pinned for it.
	r = b.Guardpm(guardpmBin, proj, nil, "install", b.Pack("contacts-unlisted-host"))
	if r.Code != 1 {
		t.Fatalf("exit %d, want 1\n%s\n%s", r.Code, r.Stdout, r.Stderr)
	}
	mustContain(t, r.Stdout,
		"contacts-unlisted-host@1.0.0 new none FAILED → needs approval",
		"guardpm approve contacts-unlisted-host --net unlisted.guardpm.test")
	if pol := harness.Policy(t, proj); strings.Contains(string(pol), "contacts-unlisted-host") {
		t.Errorf("it was pinned:\n%s", pol)
	}
}

// The M26 review focus, end to end: an npm option is refused before npm
// runs, so the project is untouched.
func TestInstallRefusesNpmOptions(t *testing.T) {
	b, _, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{Deps: []string{"writes-own-dir"}})
	before, _ := os.ReadFile(filepath.Join(proj, "package.json"))
	lockBefore, _ := os.ReadFile(filepath.Join(proj, "package-lock.json"))
	for _, args := range [][]string{
		{"install", "--foreground-scripts", b.Pack("slow-script")},
		{"install", b.Pack("slow-script"), "--ignore-scripts=false"},
		{"install", "--", "--foreground-scripts"},
		{"install", "github:user/repo"},
	} {
		r := b.Guardpm(guardpmBin, proj, nil, args...)
		if r.Code != 2 {
			t.Errorf("%v: exit %d, want 2\n%s", args, r.Code, r.Stderr)
		}
	}
	after, _ := os.ReadFile(filepath.Join(proj, "package.json"))
	lockAfter, _ := os.ReadFile(filepath.Join(proj, "package-lock.json"))
	if string(after) != string(before) || string(lockAfter) != string(lockBefore) {
		t.Error("a refused install changed the project")
	}
	if _, err := os.Stat(filepath.Join(proj, "node_modules")); !os.IsNotExist(err) {
		t.Error("a refused install ran npm")
	}
}
