package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	plan, err := runplan.Write(t.TempDir(), &runplan.Plan{
		ProjectDir: project,
		NodeDir:    "/usr/bin",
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
