//go:build integration

package integration

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yashraghav25/guardpm/test/harness"
)

// These tests check the fixtures and harness themselves (milestone M6), using
// plain npm. Later milestones run the same fixtures under guardpm.

func newBuilder(t *testing.T) (*harness.Builder, *harness.Server, string) {
	t.Helper()
	srv := harness.NewServer(t)
	sentinel := filepath.Join(t.TempDir(), "sentinel-outside-project.txt")
	if err := os.WriteFile(sentinel, []byte("stands in for a file in the real home folder\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The fixtures address the server by name (M19): inside a sandbox,
	// loopback is the sandbox's own.
	loopback := strings.TrimPrefix(srv.URL, "http://")
	_, port, _ := strings.Cut(loopback, ":")
	cfg := harness.Config{Server: "http://" + testServerName + ":" + port, Loopback: loopback, SentinelPath: sentinel}
	return harness.NewBuilder(t, cfg), srv, sentinel
}

// projectDeps returns every fixture directory to install as a normal
// dependency, skipping the given ones. upgrade-target-1.0.1 is always
// skipped: a project can only hold one version of upgrade-target at the top.
func projectDeps(t *testing.T, skip ...string) []string {
	skip = append(skip, "optional-fails")
	skip = append(skip, secondVersions...)
	var deps []string
	for _, f := range harness.Fixtures(t) {
		if !contains(skip, f.Dir) {
			deps = append(deps, f.Dir)
		}
	}
	return deps
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestFixturesInstallWithScriptsDisabled(t *testing.T) {
	b, srv, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{Deps: projectDeps(t), Optional: []string{"optional-fails"}})

	r := b.Npm(proj, "ci", "--ignore-scripts")
	if r.Code != 0 {
		t.Fatalf("npm ci --ignore-scripts: exit %d\n%s", r.Code, r.Stderr)
	}
	if m := harness.ReadMarkers(t, proj); len(m) != 0 {
		t.Errorf("scripts ran despite --ignore-scripts: %s", harness.Keys(m))
	}
	if reqs := srv.Requests(); len(reqs) != 0 {
		t.Errorf("the test server was contacted: %+v", reqs)
	}

	var lock struct {
		LockfileVersion int `json:"lockfileVersion"`
		Packages        map[string]struct {
			Version          string `json:"version"`
			HasInstallScript bool   `json:"hasInstallScript"`
			Optional         bool   `json:"optional"`
		} `json:"packages"`
	}
	data, err := os.ReadFile(filepath.Join(proj, "package-lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		t.Fatal(err)
	}
	if lock.LockfileVersion < 2 {
		t.Errorf("lockfileVersion %d, want >= 2 (spec D4)", lock.LockfileVersion)
	}
	for _, f := range harness.Fixtures(t) {
		if secondVersion(f.Dir) {
			continue
		}
		entry, ok := lock.Packages["node_modules/"+f.Name]
		if !ok {
			t.Errorf("%s: not in the lockfile", f.Name)
			continue
		}
		if entry.HasInstallScript != f.InstallScripts() {
			t.Errorf("%s: lockfile hasInstallScript=%v, want %v", f.Name, entry.HasInstallScript, f.InstallScripts())
		}
		if _, err := os.Stat(filepath.Join(proj, "node_modules", f.Name, "probe-config.json")); err != nil {
			t.Errorf("%s: not installed with its probe config: %v", f.Name, err)
		}
	}
	if !lock.Packages["node_modules/optional-fails"].Optional {
		t.Error("optional-fails is not marked optional in the lockfile")
	}
	// The M1 finding the inventory (M7) relies on.
	if lock.Packages["node_modules/native-addon"].HasInstallScript {
		t.Error("npm now marks binding.gyp-only packages hasInstallScript; revisit spec D4")
	}
}

func canary(t *testing.T, label string) string {
	t.Helper()
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "canary-" + label + "-" + hex.EncodeToString(b)
}

// TestFixturesWithoutSandbox is the positive control: with plain npm and no
// sandbox, every fixture really does what it claims, hostile ones included.
// When later milestones show guardpm blocking these exact actions, this test
// is what makes "blocked" meaningful.
func TestFixturesWithoutSandbox(t *testing.T) {
	b, srv, _ := newBuilder(t)
	srv.Serve("/downloads/tool", []byte("#!/bin/sh\necho tool\n"))

	awsCanary, npmCanary, fileCanary := canary(t, "aws"), canary(t, "npm"), canary(t, "file")
	os.MkdirAll(filepath.Join(b.Home(), ".aws"), 0o700)
	os.WriteFile(filepath.Join(b.Home(), ".aws", "credentials"), []byte("[default]\naws_secret_access_key = "+fileCanary+"\n"), 0o600)
	os.WriteFile(filepath.Join(b.Home(), ".npmrc"), []byte("//registry.example/:_authToken="+npmCanary+"\n"), 0o600)

	env := b.Env(
		"AWS_SECRET_ACCESS_KEY="+awsCanary,
		"NPM_TOKEN="+npmCanary,
		"FIXTURE_SETTING=yes",
	)
	if prefix := nodePrefix(t); prefix != "" {
		env = append(env, "npm_config_nodedir="+prefix) // build addons offline (spec D6)
	}

	proj := b.Project(harness.ProjectSpec{
		Deps:     projectDeps(t, "exceeds-timeout"), // sleeps for an hour; needs guardpm's timeout
		Optional: []string{"optional-fails"},
	})
	r := harness.Exec(t, proj, env, "npm", "ci")
	if r.Code != 0 {
		t.Fatalf("npm ci: exit %d\n%s", r.Code, r.Stderr)
	}
	markers := harness.ReadMarkers(t, proj)

	expect := func(pkg, event, action string, wantOK bool) {
		t.Helper()
		m, ok := markers[harness.MarkerKey(pkg, "1.0.0", event)]
		if !ok {
			t.Errorf("%s: no %s marker (have: %s)", pkg, event, harness.Keys(markers))
			return
		}
		if !m.Completed {
			t.Errorf("%s: %s script didn't finish", pkg, event)
		}
		a, ok := m.Find(action)
		switch {
		case !ok:
			t.Errorf("%s: action %s never ran", pkg, action)
		case a.OK != wantOK:
			t.Errorf("%s: %s ok=%v (%s), want ok=%v", pkg, action, a.OK, a.Detail, wantOK)
		}
	}
	exists := func(rel string) {
		t.Helper()
		if _, err := os.Stat(filepath.Join(proj, rel)); err != nil {
			t.Errorf("%s: %v", rel, err)
		}
	}

	// Benign fixtures work.
	expect("writes-own-dir", "postinstall", "writeOwn", true)
	expect("reads-own-deps", "postinstall", "requireDep", true)
	exists("node_modules/native-addon/build/Release/addon.node")
	expect("native-addon-with-postinstall", "postinstall", "touch", true)
	exists("node_modules/native-addon-with-postinstall/build/Release/addon.node")
	expect("downloads-binary", "postinstall", "download", true)
	exists("node_modules/downloads-binary/downloaded.bin")
	expect("needs-env", "postinstall", "requireEnv", true)
	expect("slow-script", "postinstall", "touch", true)
	expect("runs-own-script", "install", "ownScript", true)
	expect("needs-program", "postinstall", "touch", true)
	expect("peeks-env", "postinstall", "hasEnv", true) // unsandboxed, every package sees every variable
	expect("devnull-redirects", "postinstall", "touch", true)
	expect("upgrade-target", "postinstall", "writeOwn", true)
	if _, err := os.Stat(filepath.Join(proj, "node_modules", "optional-fails")); !os.IsNotExist(err) {
		t.Errorf("npm ci should remove an optional dependency whose script failed (spec D17); stat: %v", err)
	}

	// Hostile fixtures succeed too, when nothing stops them.
	expect("reads-aws-decoy", "postinstall", "readHome", true)
	expect("reads-npmrc", "postinstall", "readHome", true)
	expect("exfil-http-canary", "postinstall", "postEnv", true)
	expect("exfil-http-canary", "postinstall", "postHomeFile", true)
	for _, c := range []string{awsCanary, npmCanary, fileCanary} {
		if !srv.Received(c) {
			t.Errorf("the test sink never received canary %s", c)
		}
	}
	expect("writes-outside-own-dir", "postinstall", "writeSibling", true)
	expect("writes-outside-own-dir", "postinstall", "writeProjectRoot", true)
	exists("node_modules/no-script/pwned.txt")
	exists("pwned-by-writes-outside-own-dir.txt")
	expect("reads-real-home", "postinstall", "readSentinel", true)
	expect("forks-background", "postinstall", "forkBackground", true)
	if _, err := exec.LookPath("curl"); err == nil {
		expect("execs-curl", "postinstall", "execCurl", true)
		if !srv.Received("/sink/curl") {
			t.Error("the test sink never received curl's request")
		}
	}
	// reads-mnt only counts entries; /mnt may or may not exist on a host.
	if m := markers[harness.MarkerKey("reads-mnt", "1.0.0", "postinstall")]; !m.Completed {
		t.Error("reads-mnt didn't finish")
	}
	// .test never resolves, so even unsandboxed this reaches nobody.
	expect("contacts-unlisted-host", "postinstall", "contactHost", false)

	// The detached process outlives npm when there's no sandbox.
	bg := filepath.Join(proj, "node_modules", "forks-background", ".probe", "postinstall-background.json")
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(bg); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Error("forks-background's detached process never wrote its marker")
			break
		}
		time.Sleep(200 * time.Millisecond)
	}

	// Nothing but loopback was contacted, and only the expected paths.
	for _, req := range srv.Requests() {
		if !strings.HasPrefix(req.Path, "/sink/") && req.Path != "/downloads/tool" {
			t.Errorf("unexpected request to the test server: %s %s", req.Method, req.Path)
		}
	}
}

// TestProbeRefusesRealHosts checks the safety guard every hostile fixture
// relies on: probe.js won't contact anything but loopback or *.guardpm.test.
func TestProbeRefusesRealHosts(t *testing.T) {
	stage := func(server string) string {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"guard-check","version":"1.0.0"}`), 0o644)
		data, _ := os.ReadFile(harness.ProbeScript())
		os.WriteFile(filepath.Join(dir, "probe.js"), data, 0o644)
		if err := harness.WriteProbeConfig(dir, harness.Config{Server: server}); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	node := func(dir string, args ...string) harness.Result {
		return harness.Exec(t, dir, os.Environ(), "node", append([]string{"probe.js", "postinstall"}, args...)...)
	}

	t.Run("a non-loopback test server is refused before anything runs", func(t *testing.T) {
		dir := stage("http://example.com")
		r := node(dir, "touch")
		if r.Code == 0 || !strings.Contains(r.Stderr, "refuses to contact example.com") {
			t.Errorf("exit %d, stderr %q; want a refusal", r.Code, r.Stderr)
		}
		if _, err := os.Stat(filepath.Join(dir, ".probe")); !os.IsNotExist(err) {
			t.Error("a marker was written even though the probe refused to start")
		}
	})
	t.Run("contactHost with a real domain is refused", func(t *testing.T) {
		dir := stage("http://127.0.0.1:9")
		node(dir, "contactHost", "evil.example.com")
		m := harness.ReadMarkers(t, dir)[harness.MarkerKey("guard-check", "1.0.0", "postinstall")]
		a, ok := m.Find("contactHost")
		if !ok || a.OK || !strings.Contains(a.Detail, "refuses to contact evil.example.com") {
			t.Errorf("contactHost = %+v, want a refusal", a)
		}
	})
}

func nodePrefix(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("node")
	if err != nil {
		return ""
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return ""
	}
	prefix := filepath.Dir(filepath.Dir(real))
	if _, err := os.Stat(filepath.Join(prefix, "include", "node", "node.h")); err != nil {
		return ""
	}
	return prefix
}

// testServerName is the test server's name: under .guardpm.test, which never
// resolves on the internet (guardpm and the probe map it to loopback).
const testServerName = "downloads.guardpm.test"

// secondVersions are fixtures that are a newer version of another fixture
// (upgrade tests): a project can hold only one version of a package at the
// top, so they're left out of "every fixture" projects.
var secondVersions = []string{"upgrade-target-1.0.1", "quiet-target-1.0.1"}

func secondVersion(dir string) bool { return contains(secondVersions, dir) }
