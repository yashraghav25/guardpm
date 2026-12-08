package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/internal/runlog"
	"github.com/yashraghav25/guardpm/internal/runplan"
	"github.com/yashraghav25/guardpm/internal/sandbox"
)

// Starting the inner sandbox needs bwrap, so that path is covered end to end
// (test/integration); these check every path that decides not to run. The
// identification rules themselves are tested in package runplan.

// shimProject makes a project with a scripted package and a run plan for
// it, and points the shim at the plan.
func shimProject(t *testing.T) string {
	t.Helper()
	project := t.TempDir()
	for _, p := range []string{"node_modules/esbuild", "node_modules/core-js"} {
		if err := os.MkdirAll(filepath.Join(project, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	runDir := t.TempDir()
	runLog, err := runlog.Create(runDir)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := runplan.Write(runDir, &runplan.Plan{
		ProjectDir: project,
		NodeDir:    "/usr/bin",
		RunLog:     runLog,
		Packages: []runplan.Package{
			{Path: "node_modules/esbuild", Name: "esbuild", Version: "0.25.0", Integrity: "sha512-esbuild", Status: "new"},
			{Path: "node_modules/core-js", Name: "core-js", Version: "3.0.0", Integrity: "sha512-corejs", DeniedByNPM: true, Status: "denied-by-npm-policy"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(sandbox.PlanEnv, plan)
	t.Setenv("npm_lifecycle_event", "postinstall")
	return project
}

// shimLog is what the shim recorded in the run log of shimProject's plan.
func shimLog(t *testing.T) []runlog.Entry {
	t.Helper()
	plan, err := runplan.Read(os.Getenv(sandbox.PlanEnv))
	if err != nil {
		t.Fatal(err)
	}
	entries, err := runlog.Read(plan.RunLog)
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

// onlyEntry checks that the log holds exactly one entry, with this
// path, event and action.
func onlyEntry(t *testing.T, path string, action runlog.Action) runlog.Entry {
	t.Helper()
	entries := shimLog(t)
	if len(entries) != 1 || entries[0].Path != path || entries[0].Event != "postinstall" || entries[0].Action != action {
		t.Fatalf("run log = %+v, want one %s postinstall entry for %q", entries, action, path)
	}
	if entries[0].Start.IsZero() {
		t.Error("the entry has no start time")
	}
	return entries[0]
}

func setIdentity(t *testing.T, name, version, integrity string) {
	t.Setenv("npm_package_name", name)
	t.Setenv("npm_package_version", version)
	t.Setenv("npm_package_integrity", integrity)
}

func TestShimRefusesAnythingButNpmsCallShape(t *testing.T) {
	shimProject(t)
	for _, args := range [][]string{
		{},
		{"-c"},
		{"-x", "echo hi"},
		{"-c", "echo hi", "extra"},
		{"echo hi"},
	} {
		code, _, stderr := run(append([]string{"__shim"}, args...)...)
		if code != ExitEnvUsage || !strings.Contains(stderr, "npm calls its script shell as `-c <script>`") {
			t.Errorf("%q: code %d, stderr %q", args, code, stderr)
		}
	}
}

func TestShimRefusesOutsideTheOuterSandbox(t *testing.T) {
	t.Setenv(sandbox.PlanEnv, "")
	code, _, stderr := run("__shim", "-c", "echo hi")
	if code != ExitEnvUsage || !strings.Contains(stderr, "not inside guardpm's outer sandbox") {
		t.Errorf("code %d, stderr %q", code, stderr)
	}
}

func TestShimRefusesAnUnreadablePlan(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "plan.json")
	os.WriteFile(bad, []byte("{not json"), 0o600)
	for _, path := range []string{bad, filepath.Join(t.TempDir(), "missing.json")} {
		t.Setenv(sandbox.PlanEnv, path)
		code, _, stderr := run("__shim", "-c", "echo hi")
		if code != ExitEnvUsage || !strings.Contains(stderr, "reading guardpm's plan") {
			t.Errorf("%s: code %d, stderr %q", path, code, stderr)
		}
	}
}

func TestShimDefersTheProjectsOwnScripts(t *testing.T) {
	project := shimProject(t)
	t.Chdir(project)
	code, stdout, stderr := run("__shim", "-c", "touch should-not-exist")
	if code != ExitOK || stdout != "" || !strings.Contains(stderr, `deferring your project's own "postinstall" script`) {
		t.Errorf("code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(project, "should-not-exist")); !os.IsNotExist(err) {
		t.Error("the deferred script ran")
	}
	onlyEntry(t, "", runlog.DeferredRoot)
}

// A call the shim can't record doesn't go ahead: the log must vouch for
// every call (M14).
func TestShimRefusesWhenItCantRecord(t *testing.T) {
	project := shimProject(t)
	plan, err := runplan.Read(os.Getenv(sandbox.PlanEnv))
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(plan.RunLog)
	for _, c := range []struct{ dir, name, version, integrity string }{
		{".", "", "", ""}, // the project's own script
		{"node_modules/core-js", "core-js", "3.0.0", "sha512-corejs"}, // a denied package
	} {
		t.Chdir(filepath.Join(project, c.dir))
		setIdentity(t, c.name, c.version, c.integrity)
		code, _, stderr := run("__shim", "-c", "touch should-not-exist")
		if code != ExitEnvUsage || !strings.Contains(stderr, "run log") {
			t.Errorf("%s: code %d, stderr %q", c.dir, code, stderr)
		}
	}
	if _, err := os.Stat(plan.RunLog); !os.IsNotExist(err) {
		t.Error("the shim created a run log of its own")
	}
}

func TestShimSkipsPackagesDeniedByAllowScripts(t *testing.T) {
	project := shimProject(t)
	t.Chdir(filepath.Join(project, "node_modules/core-js"))
	setIdentity(t, "core-js", "3.0.0", "sha512-corejs")
	code, _, stderr := run("__shim", "-c", "touch should-not-exist")
	if code != ExitOK || !strings.Contains(stderr, "skipping core-js@3.0.0 postinstall: your package.json allowScripts denies it") {
		t.Errorf("code %d, stderr %q", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(project, "node_modules/core-js/should-not-exist")); !os.IsNotExist(err) {
		t.Error("the denied script ran")
	}
	if e := onlyEntry(t, "node_modules/core-js", runlog.DeniedByNPM); e.Name != "core-js" || e.Version != "3.0.0" {
		t.Errorf("entry = %+v", e)
	}
}

func TestShimRefusesWhatItCantIdentify(t *testing.T) {
	tests := []struct {
		name                     string
		dir                      string
		pkgName, version, integr string
		want                     string
	}{
		{"fake name", "node_modules/esbuild", "evil", "0.25.0", "sha512-esbuild", `npm says npm_package_name="evil"`},
		{"fake integrity", "node_modules/esbuild", "esbuild", "0.25.0", "sha512-forged", `npm says npm_package_integrity="sha512-forged"`},
		{"not in the inventory", "node_modules", "esbuild", "0.25.0", "sha512-esbuild", "node_modules isn't a package with install scripts"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			project := shimProject(t)
			t.Chdir(filepath.Join(project, tt.dir))
			setIdentity(t, tt.pkgName, tt.version, tt.integr)
			code, _, stderr := run("__shim", "-c", "touch should-not-exist")
			if code != ExitEnvUsage || !strings.Contains(stderr, "refusing to run: "+tt.want) {
				t.Errorf("code %d, stderr %q", code, stderr)
			}
			if e := onlyEntry(t, tt.dir, runlog.Refused); !strings.Contains(e.Reason, tt.want) {
				t.Errorf("the refusal's reason isn't recorded: %+v", e)
			}
		})
	}
}

func TestNpmVariablesPassOnlyNpms(t *testing.T) {
	got := npmVariables([]string{
		"npm_package_name=esbuild",
		"npm_lifecycle_event=postinstall",
		"npm_config_nodedir=/usr/local",
		"GUARDPM_PLAN=/tmp/run/plan.json",
		"HOME=/tmp/run/home",
		"AWS_SECRET_ACCESS_KEY=secret",
		"NPM_TOKEN=secret", // upper case: not one of npm's script variables
		"npm_bad-name=x",
	})
	want := map[string]string{
		"npm_package_name":    "esbuild",
		"npm_lifecycle_event": "postinstall",
		"npm_config_nodedir":  "/usr/local",
	}
	if len(got) != len(want) {
		t.Errorf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
}

// M19: a package without its own proxy socket in the plan never runs: its
// network attempts would be invisible.
func TestShimRefusesAPackageWithoutASocket(t *testing.T) {
	project := shimProject(t) // its plan lists no sockets
	t.Chdir(filepath.Join(project, "node_modules/esbuild"))
	setIdentity(t, "esbuild", "0.25.0", "sha512-esbuild")
	code, _, stderr := run("__shim", "-c", "touch should-not-exist")
	if code != ExitEnvUsage || !strings.Contains(stderr, "esbuild@0.25.0 has no proxy socket in guardpm's plan") {
		t.Errorf("code %d, stderr %q", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(project, "node_modules/esbuild/should-not-exist")); !os.IsNotExist(err) {
		t.Error("the script ran")
	}
	onlyEntry(t, "node_modules/esbuild", runlog.Refused)
}

// M20 review focus: the outer sandbox holds every package's grants; a
// script gets npm's variables and its own package's grants, nothing else.
func TestScriptEnvGetsOnlyItsOwnGrants(t *testing.T) {
	environ := []string{
		"npm_lifecycle_event=postinstall",
		"FIXTURE_SETTING=mine",         // granted to this package
		"OTHER_PACKAGES_SECRET=theirs", // granted to another package
		"HTTP_PROXY=http://evil:8080",  // never from outside (the sandbox sets it)
		"PATH=/usr/bin",
		"npm_config_proxy=http://evil:8080",
	}
	got := scriptEnv(environ, []string{"FIXTURE_SETTING", "NOT_SET_ANYWHERE", "HTTP_PROXY"})
	want := map[string]string{"npm_lifecycle_event": "postinstall", "FIXTURE_SETTING": "mine"}
	if len(got) != len(want) {
		t.Errorf("env = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if _, ok := scriptEnv(environ, nil)["FIXTURE_SETTING"]; ok {
		t.Error("a package without the grant got the variable")
	}
}

// M21: a package without its own decoy home in the plan never runs: a
// harvester must find fakes, never an empty home.
func TestShimRefusesAPackageWithoutADecoyHome(t *testing.T) {
	project := shimProject(t)
	plan, err := runplan.Read(os.Getenv(sandbox.PlanEnv))
	if err != nil {
		t.Fatal(err)
	}
	plan.Packages[0].Socket = "/tmp/some.sock" // has a socket, but no home
	if _, err := runplan.Write(filepath.Dir(os.Getenv(sandbox.PlanEnv)), plan); err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Join(project, "node_modules/esbuild"))
	setIdentity(t, "esbuild", "0.25.0", "sha512-esbuild")
	code, _, stderr := run("__shim", "-c", "touch should-not-exist")
	if code != ExitEnvUsage || !strings.Contains(stderr, "esbuild@0.25.0 has no decoy home in guardpm's plan") {
		t.Errorf("code %d, stderr %q", code, stderr)
	}
}

func TestWithDecoysOverridesNothingButDecoys(t *testing.T) {
	env := withDecoys(map[string]string{"npm_lifecycle_event": "postinstall", "FIXTURE_SETTING": "granted"},
		map[string]string{"AWS_SECRET_ACCESS_KEY": "fake", "NPM_TOKEN": "npm_fake"})
	if env["AWS_SECRET_ACCESS_KEY"] != "fake" || env["NPM_TOKEN"] != "npm_fake" || env["FIXTURE_SETTING"] != "granted" || len(env) != 4 {
		t.Errorf("env = %v", env)
	}
}
