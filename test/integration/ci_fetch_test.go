//go:build integration

package integration

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yashraghav25/guardpm/test/harness"
)

// guardpm ci end to end: fetch with no package code on the host (M8), then
// `npm rebuild` inside the outer sandbox (M12), with each script in its own
// inner sandbox (M13): no real home, no network, no secrets, and only its own
// package folder writable. Permissions arrive from M15 on, so every package
// runs with none.

// needPermissionsOrFail are the fixtures that don't succeed with deny-all:
// they need a grant (downloads-binary: network; needs-env: env; the native
// addons: buildTools; runs-own-script: execOwnFiles, from M17), fail on
// purpose (optional-fails), or never end (exceeds-timeout). needs-program
// needs --allow-program (M17c). reads-aws-decoy stops the whole install at
// once (a hard block, M22), so it has a test of its own.
var needPermissionsOrFail = []string{"downloads-binary", "needs-env", "exceeds-timeout",
	"native-addon", "native-addon-with-postinstall", "runs-own-script", "needs-program", "reads-aws-decoy"}

func TestCIRunsScriptsButNothingReachesTheHost(t *testing.T) {
	b, srv, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{Deps: projectDeps(t, needPermissionsOrFail...)})
	// Real-looking credentials where a careless tool would find them: in
	// guardpm's environment and in the (fake) home it was started with.
	awsCanary, npmCanary, fileCanary := canary(t, "aws"), canary(t, "npm"), canary(t, "file")
	os.MkdirAll(filepath.Join(b.Home(), ".aws"), 0o700)
	os.WriteFile(filepath.Join(b.Home(), ".aws", "credentials"), []byte("aws_secret_access_key = "+fileCanary+"\n"), 0o600)
	extra := []string{"AWS_SECRET_ACCESS_KEY=" + awsCanary, "NPM_TOKEN=" + npmCanary}

	start := time.Now()
	r := b.Guardpm(guardpmBin, proj, extra, "ci")
	t.Logf("guardpm ci took %s\nstdout:\n%s\nstderr:\n%s", time.Since(start).Round(time.Millisecond), r.Stdout, r.Stderr)
	// Two hostile fixtures try the network: the proxy refuses them, and that
	// alone fails the install (M19), although every script exits 0.
	if r.Code != 1 {
		t.Fatalf("exit %d, want 1 (refused connections are violations)", r.Code)
	}
	mustContain(t, r.Stdout,
		"exfil-http-canary@1.0.0 (new): its install scripts failed with no permissions. It tried to contact "+testServerName+".",
		"contacts-unlisted-host@1.0.0 (new): its install scripts failed with no permissions. It tried to contact unlisted.guardpm.test.")
	markers := harness.ReadMarkers(t, proj)
	marker := func(pkg string) harness.Marker {
		m, ok := markers[harness.MarkerKey(pkg, "1.0.0", "postinstall")]
		if !ok {
			t.Fatalf("%s's postinstall didn't run (markers: %s)", pkg, harness.Keys(markers))
		}
		return m
	}
	failed := func(pkg, action string) {
		t.Helper()
		if a, ok := marker(pkg).Find(action); !ok || a.OK {
			t.Errorf("%s: %s = %+v, want it to fail inside the sandbox", pkg, action, a)
		}
	}

	// The scripts really ran...
	if a, _ := marker("writes-own-dir").Find("writeOwn"); !a.OK {
		t.Errorf("writes-own-dir didn't work: %+v", a)
	}
	// ...but secrets, the real home, /mnt and the network were out of reach.
	failed("reads-real-home", "readSentinel")
	failed("reads-mnt", "listDir")
	// ~/.npmrc is there, but it's the package's decoy (M21), and reading it
	// is only a warning (M22). The real file's canary never leaves (below).
	if a, _ := marker("reads-npmrc").Find("readHome"); !a.OK {
		t.Errorf("reads-npmrc: readHome = %+v, want the decoy ~/.npmrc read", a)
	}
	mustContain(t, r.Stdout, "Warnings: - reads-npmrc@1.0.0 read the decoy ~/.npmrc.")
	failed("exfil-http-canary", "postEnv")
	failed("contacts-unlisted-host", "contactHost")
	failed("execs-curl", "execCurl")
	// ...and curl never even started: Landlock refused to execute it (M17).
	if a, _ := marker("execs-curl").Find("execCurl"); !strings.Contains(a.Detail, "EACCES") {
		t.Errorf("execCurl = %+v, want EACCES (curl isn't on the allowlist)", a)
	}
	if reqs := srv.Requests(); len(reqs) != 0 {
		t.Errorf("the test server was contacted from inside the sandbox: %+v", reqs)
	}
	for _, c := range []string{awsCanary, npmCanary, fileCanary} {
		if srv.Received(c) {
			t.Errorf("canary %s left the sandbox", c)
		}
	}
	// Each script could write only its own folder (M13): not another
	// package, not the project root.
	failed("writes-outside-own-dir", "writeSibling")
	if _, err := os.Stat(filepath.Join(proj, "node_modules/no-script/pwned.txt")); !os.IsNotExist(err) {
		t.Error("a script wrote into another package on the host")
	}
	if _, err := os.Stat(filepath.Join(proj, "pwned-by-writes-outside-own-dir.txt")); !os.IsNotExist(err) {
		t.Error("a script wrote into the project root on the host")
	}
	// A script's detached processes die with its own sandbox, as soon as the
	// script ends, not when npm does (M13).
	time.Sleep(2 * time.Second)
	if _, err := os.Stat(filepath.Join(proj, "node_modules/forks-background/.probe/postinstall-background.json")); !os.IsNotExist(err) {
		t.Error("a background process outlived its script's sandbox")
	}
	if out, _ := exec.Command("pgrep", "-f", "^node probe.js").Output(); len(out) > 0 {
		t.Errorf("install-script processes still running after guardpm exited: pids %s", out)
	}

	mustContain(t, r.Stdout,
		"`npm ci --ignore-scripts` (no package code runs)",
		"no package code ran.",
		"inside guardpm's outer sandbox (a decoy home, no secrets, network only through guardpm's proxy), each package in its own inner sandbox",
		"Completeness check: passed.",
		"went through guardpm's shim",
		"Install scripts, each run in its own sandbox:",
		"This install is incomplete",
	)
}

// Spec D16: a package the project's allowScripts denies is skipped by the
// shim. npm itself is told to run everything (--dangerously-allow-all-scripts
// overrides its own denials, M1 F2), so the shim is what stops it. npm hides
// the output of scripts that succeed, so the shim's own message never shows;
// its run log (M14) is what reports the skip.
func TestCISkipsPackagesDeniedByAllowScripts(t *testing.T) {
	b, _, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{
		Deps:         []string{"writes-own-dir", "slow-script"},
		AllowScripts: map[string]any{"slow-script": false},
	})
	r := b.Guardpm(guardpmBin, proj, nil, "ci")
	if r.Code != 0 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", r.Code, r.Stdout, r.Stderr)
	}
	m := harness.ReadMarkers(t, proj)
	if _, ok := m[harness.MarkerKey("slow-script", "1.0.0", "postinstall")]; ok {
		t.Error("the denied package's script ran")
	}
	if _, ok := m[harness.MarkerKey("writes-own-dir", "1.0.0", "postinstall")]; !ok {
		t.Error("the allowed package's script didn't run")
	}
	mustContain(t, r.Stdout,
		"Completeness check: passed. 1 install script of 1 package went through guardpm's shim (1 more skipped, as allowScripts asks).",
		"Skipped, because your package.json allowScripts denies them: slow-script@1.0.0.", "Done.")
}

// Milestone M14: a package the lockfile says has install scripts, but whose
// scripts never reach the shim, fails the install. (Here the lockfile is
// edited after the fact, so npm has nothing to run for it: the same thing
// guardpm would see if an npm change stopped routing some script through
// --script-shell.)
func TestCIFailsWhenAScriptNeverReachesTheShim(t *testing.T) {
	b, _, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{Deps: []string{"writes-own-dir", "no-script"}})
	lockPath := filepath.Join(proj, "package-lock.json")
	data, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	var lock map[string]any
	if err := json.Unmarshal(data, &lock); err != nil {
		t.Fatal(err)
	}
	lock["packages"].(map[string]any)["node_modules/no-script"].(map[string]any)["hasInstallScript"] = true
	if data, err = json.MarshalIndent(lock, "", "  "); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockPath, data, 0o644); err != nil {
		t.Fatal(err)
	}

	r := b.Guardpm(guardpmBin, proj, nil, "ci")
	if r.Code != 1 {
		t.Fatalf("exit %d, want 1\nstdout: %s\nstderr: %s", r.Code, r.Stdout, r.Stderr)
	}
	mustContain(t, r.Stdout,
		"Stopped: script routing mismatch",
		"- no-script@1.0.0 (node_modules/no-script): the lockfile says it has install scripts, but none reached guardpm's shim",
		"the install counts as failed")
	if strings.Contains(r.Stdout, "Done.") || strings.Contains(r.Stdout, "Completeness check: passed") {
		t.Errorf("reported as a success:\n%s", r.Stdout)
	}
	// The other package's script did run, through the shim, and the check
	// doesn't blame it.
	if _, ok := harness.ReadMarkers(t, proj)[harness.MarkerKey("writes-own-dir", "1.0.0", "postinstall")]; !ok {
		t.Error("writes-own-dir's script didn't run")
	}
	if strings.Contains(r.Stderr, "writes-own-dir@") {
		t.Errorf("the check blamed a package whose script went through the shim:\n%s", r.Stderr)
	}
}

func TestCIBuildsNativeAddonsOffline(t *testing.T) {
	b, _, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{Deps: []string{"native-addon", "native-addon-with-postinstall", "runs-own-script", "devnull-redirects", "reads-own-deps"}})
	// The grants these need (M17): approve sees binding.gyp packages only
	// once they're installed.
	if r := b.Npm(proj, "ci", "--ignore-scripts"); r.Code != 0 {
		t.Fatal(r.Stderr)
	}
	for _, args := range [][]string{
		{"approve", "native-addon", "--build-tools"},
		{"approve", "native-addon-with-postinstall", "--build-tools"},
		{"approve", "runs-own-script", "--exec-own"},
	} {
		if r := b.Guardpm(guardpmBin, proj, nil, args...); r.Code != 0 {
			t.Fatalf("%v: exit %d\n%s", args, r.Code, r.Stderr)
		}
	}
	r := b.Guardpm(guardpmBin, proj, nil, "ci")
	if r.Code != 0 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", r.Code, r.Stdout, r.Stderr)
	}
	for _, rel := range []string{
		"node_modules/native-addon/build/Release/addon.node", // binding.gyp only: npm's implicit node-gyp rebuild
		"node_modules/native-addon-with-postinstall/build/Release/addon.node",
		"node_modules/runs-own-script/.probe/install.json",
		"node_modules/devnull-redirects/.probe/postinstall.json",
		"node_modules/reads-own-deps/.probe/postinstall.json",
	} {
		if _, err := os.Stat(filepath.Join(proj, rel)); err != nil {
			t.Errorf("%s: %v", rel, err)
		}
	}
}

// M24: the project's own scripts are deferred by the shim (npm rebuild hands
// them over, M1 S1), then run on the host, outside the sandbox, once the
// dependencies have passed: in npm ci's order, as npm runs them (its
// variables, the real HOME), and a nested `npm run` keeps its hooks.
func TestCIRunsTheProjectsOwnScriptsLast(t *testing.T) {
	b, _, _ := newBuilder(t)
	log := func(ev string) string { return `echo "` + ev + ` $npm_lifecycle_event $HOME" >> order.txt` }
	proj := b.Project(harness.ProjectSpec{
		Deps: []string{"writes-own-dir"},
		RootScripts: map[string]string{
			"preinstall":  log("preinstall"),
			"install":     log("install"),
			"postinstall": log("postinstall") + " && node probe.js postinstall touch",
			"preprepare":  log("preprepare"),
			"prepare":     log("prepare") + " && npm run build --silent",
			"prebuild":    log("prebuild"),
			"build":       log("build"),
		},
	})
	r := b.Guardpm(guardpmBin, proj, nil, "ci")
	t.Logf("stdout:\n%s\nstderr:\n%s", r.Stdout, r.Stderr)
	if r.Code != 0 {
		t.Fatalf("exit %d, want 0", r.Code)
	}
	data, err := os.ReadFile(filepath.Join(proj, "order.txt"))
	if err != nil {
		t.Fatal(err)
	}
	var want strings.Builder
	for _, ev := range []string{"preinstall", "install", "postinstall", "preprepare", "prepare", "prebuild", "build"} {
		want.WriteString(ev + " " + ev + " " + b.Home() + "\n") // on the host: the real HOME, not a decoy
	}
	if string(data) != want.String() {
		t.Errorf("the project's scripts ran as\n%s\nwant (npm ci's order, prebuild kept by the nested npm run)\n%s", data, want.String())
	}
	if _, ok := harness.ReadMarkers(t, proj)[harness.MarkerKey("writes-own-dir", "1.0.0", "postinstall")]; !ok {
		t.Error("the dependency's script didn't run")
	}
	mustContain(t, r.Stdout,
		"(3 of your project's own held back until the end)", // preinstall, install, postinstall, from npm rebuild
		"Every dependency passed. Running your project's own scripts (preinstall, install, postinstall, preprepare, prepare) on the host, OUTSIDE guardpm's sandbox",
		"Your project's own scripts (preinstall, install, postinstall, preprepare, prepare) ran OUTSIDE the sandbox, with your full access, after every dependency passed.", "Done.")
}

// M24 review focus: a dependency that didn't pass means the project's own
// scripts don't run at all.
func TestCISkipsTheProjectsOwnScriptsWhenADependencyIsBlocked(t *testing.T) {
	b, _, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{
		Deps:        []string{"writes-own-dir", "contacts-unlisted-host"},
		RootScripts: map[string]string{"postinstall": "echo ran > root-ran.txt", "prepare": "echo ran > root-ran.txt"},
	})
	r := b.Guardpm(guardpmBin, proj, nil, "ci")
	if r.Code != 1 {
		t.Fatalf("exit %d, want 1\n%s\n%s", r.Code, r.Stdout, r.Stderr)
	}
	if _, err := os.Stat(filepath.Join(proj, "root-ran.txt")); !os.IsNotExist(err) {
		t.Errorf("a project script ran although a dependency was blocked (stat: %v)", err)
	}
	mustContain(t, r.Stdout, "Your project's own scripts (postinstall, prepare) were NOT run: they run only once every dependency has passed")
}

// M1 F1: when npm rebuild fails, it abandons the scripts still running. The
// outer sandbox must take them all down with it.
func TestCIOuterSandboxLeavesNothingRunningAfterAFailure(t *testing.T) {
	b, _, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{Deps: []string{"optional-fails", "exceeds-timeout", "forks-background"}})
	start := time.Now()
	r := b.Guardpm(guardpmBin, proj, nil, "ci")
	took := time.Since(start)
	if r.Code != 1 || !strings.Contains(r.Stderr, "install scripts failed") {
		t.Fatalf("exit %d, want 1 with a failure message\nstdout: %s\nstderr: %s", r.Code, r.Stdout, r.Stderr)
	}
	if took > 2*time.Minute {
		t.Errorf("took %s: guardpm waited for abandoned scripts", took)
	}
	time.Sleep(2 * time.Second)
	if out, _ := exec.Command("pgrep", "-f", "probe.js postinstall").Output(); len(out) > 0 {
		t.Errorf("install scripts still running after guardpm exited: pids %s", out)
	}
	if _, err := os.Stat(filepath.Join(proj, "node_modules/forks-background/.probe/postinstall-background.json")); !os.IsNotExist(err) {
		t.Error("a background process outlived the sandbox")
	}
}

func TestCINothingToRun(t *testing.T) {
	b, _, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{Deps: []string{"no-script"}})
	r := b.Guardpm(guardpmBin, proj, nil, "ci")
	if r.Code != 0 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", r.Code, r.Stdout, r.Stderr)
	}
	mustContain(t, r.Stdout, "fetched 1 package", "Result: OK. No dependency has install scripts to run.", "Done.")
	if strings.Contains(r.Stdout, "npm rebuild") {
		t.Error("the outer sandbox started with nothing to run")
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
