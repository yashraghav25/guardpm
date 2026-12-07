//go:build integration

package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yashraghav25/guardpm/test/harness"
)

// guardpm ci, milestone M8: preflight + `npm ci --ignore-scripts` + inventory.
// The review focus: no path where npm runs package code.

func TestCIFetchesWithoutRunningAnyScript(t *testing.T) {
	b, srv, _ := newBuilder(t)
	// Every fixture, hostile ones and the hour-long time bomb included.
	proj := b.Project(harness.ProjectSpec{
		Deps:        projectDeps(t),
		Optional:    []string{"optional-fails"},
		RootScripts: map[string]string{"postinstall": "node probe.js postinstall touch"},
	})
	// Try hard to switch scripts back on: project .npmrc and environment.
	if err := os.WriteFile(filepath.Join(proj, ".npmrc"), []byte("ignore-scripts=false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	extra := []string{
		"NPM_CONFIG_IGNORE_SCRIPTS=false",
		"npm_config_ignore_scripts=false",
		"AWS_SECRET_ACCESS_KEY=" + canary(t, "aws"),
		"NPM_TOKEN=" + canary(t, "npm"),
	}

	start := time.Now()
	r := b.Guardpm(guardpmBin, proj, extra, "ci")
	t.Logf("guardpm ci took %s\nstdout:\n%s\nstderr:\n%s", time.Since(start).Round(time.Millisecond), r.Stdout, r.Stderr)
	if r.Code != 1 {
		t.Fatalf("exit %d, want 1 (installed, but scripts not run yet)", r.Code)
	}

	// Every package is installed...
	for _, f := range harness.Fixtures(t) {
		if f.Dir == "upgrade-target-1.0.1" {
			continue
		}
		if _, err := os.Stat(filepath.Join(proj, "node_modules", f.Name, "package.json")); err != nil {
			t.Errorf("%s not installed: %v", f.Name, err)
		}
	}
	// ...and no package code ran: no marker anywhere (root included), no
	// tampering, nothing sent, nothing built, no background process.
	time.Sleep(2 * time.Second) // forks-background would act after 1.5 s
	if m := harness.ReadMarkers(t, proj); len(m) != 0 {
		t.Errorf("scripts ran: %s", harness.Keys(m))
	}
	for _, rel := range []string{
		"node_modules/no-script/pwned.txt",
		"pwned-by-writes-outside-own-dir.txt",
		"node_modules/native-addon/build",
		"node_modules/downloads-binary/downloaded.bin",
	} {
		if _, err := os.Stat(filepath.Join(proj, rel)); !os.IsNotExist(err) {
			t.Errorf("%s exists: a script ran (stat: %v)", rel, err)
		}
	}
	if reqs := srv.Requests(); len(reqs) != 0 {
		t.Errorf("the test server was contacted: %+v", reqs)
	}

	mustContain(t, r.Stdout,
		"`npm ci --ignore-scripts` (no package code runs)",
		"no package code ran.",
		"native-addon@1.0.0", "install (node-gyp rebuild)", // found after fetching (spec D4)
		"exfil-http-canary@1.0.0",
		"Your project's own scripts (postinstall) haven't run either",
		"This install is incomplete",
	)
}

func TestCINothingToRun(t *testing.T) {
	b, _, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{Deps: []string{"no-script"}})
	r := b.Guardpm(guardpmBin, proj, nil, "ci")
	if r.Code != 0 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", r.Code, r.Stdout, r.Stderr)
	}
	mustContain(t, r.Stdout, "fetched 1 package", "Done: no install scripts needed to run.")
	if _, err := os.Stat(filepath.Join(proj, "node_modules", "no-script", "index.js")); err != nil {
		t.Errorf("not installed: %v", err)
	}
}

func TestCIRefusesSymlinkedNodeModules(t *testing.T) {
	b, _, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{Deps: []string{"no-script"}})
	elsewhere := t.TempDir()
	if err := os.Symlink(elsewhere, filepath.Join(proj, "node_modules")); err != nil {
		t.Fatal(err)
	}
	r := b.Guardpm(guardpmBin, proj, nil, "ci")
	if r.Code != 2 || !strings.Contains(r.Stderr, "node_modules is a symlink") {
		t.Errorf("exit %d, stderr %q", r.Code, r.Stderr)
	}
	if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
		t.Errorf("guardpm wrote through the symlink: %v", entries)
	}
}

func TestCIRefusesOutOfScopeBeforeFetching(t *testing.T) {
	b, _, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{Deps: []string{"no-script"}})
	os.Remove(filepath.Join(proj, "package-lock.json"))
	r := b.Guardpm(guardpmBin, proj, nil, "ci")
	if r.Code != 2 || !strings.Contains(r.Stderr, "no package-lock.json") {
		t.Errorf("exit %d, stderr %q", r.Code, r.Stderr)
	}
	if _, err := os.Stat(filepath.Join(proj, "node_modules")); !os.IsNotExist(err) {
		t.Errorf("node_modules was created before the refusal (stat: %v)", err)
	}
}
