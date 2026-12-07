package runplan

import (
	"path/filepath"
	"strings"
	"testing"
)

// The M13 review focus: getting the wrong identity means getting the wrong
// permissions. Identity is the install path; npm's own variables must agree.

func testPlan() *Plan {
	return &Plan{
		ProjectDir: "/home/dev/app",
		NodeDir:    "/usr/local/bin",
		RunLog:     "/tmp/guardpm-run-1/run.log",
		Packages: []Package{
			{Path: "node_modules/esbuild", Name: "esbuild", Version: "0.25.0", Integrity: "sha512-esbuild", Status: "approved",
				Permissions: Permissions{Network: []string{"registry.npmjs.org"}}},
			// A nested duplicate: same name, another version, another path.
			{Path: "node_modules/vite/node_modules/esbuild", Name: "esbuild", Version: "0.18.0", Integrity: "sha512-old", Status: "new"},
			{Path: "node_modules/@scope/addon", Name: "@scope/addon", Version: "1.0.0", Status: "new"}, // no integrity in the lockfile
			{Path: "node_modules/core-js", Name: "core-js", Version: "3.0.0", Integrity: "sha512-corejs", DeniedByNPM: true, Status: "denied-by-npm-policy"},
		},
	}
}

// npmEnv is what npm sets for a package's script (M1 S4).
func npmEnv(name, version, integrity string) func(string) string {
	return func(k string) string {
		return map[string]string{
			"npm_package_name":      name,
			"npm_package_version":   version,
			"npm_package_integrity": integrity,
		}[k]
	}
}

func TestIdentify(t *testing.T) {
	const root = "/home/dev/app"
	nm := func(rel string) string { return filepath.Join(root, rel) }
	tests := []struct {
		name   string
		wd     string
		env    func(string) string
		action Action
		path   string // the package it must resolve to
		reason string // for Refuse
	}{
		{"an inventory package", nm("node_modules/esbuild"), npmEnv("esbuild", "0.25.0", "sha512-esbuild"), Run, "node_modules/esbuild", ""},
		{"the nested duplicate is itself, not the top-level one", nm("node_modules/vite/node_modules/esbuild"), npmEnv("esbuild", "0.18.0", "sha512-old"), Run, "node_modules/vite/node_modules/esbuild", ""},
		{"scoped, without integrity (npm says null)", nm("node_modules/@scope/addon"), npmEnv("@scope/addon", "1.0.0", "null"), Run, "node_modules/@scope/addon", ""},
		{"scoped, without integrity (unset)", nm("node_modules/@scope/addon"), npmEnv("@scope/addon", "1.0.0", ""), Run, "node_modules/@scope/addon", ""},
		{"a trailing slash is the same folder", nm("node_modules/esbuild") + "/", npmEnv("esbuild", "0.25.0", "sha512-esbuild"), Run, "node_modules/esbuild", ""},
		{"the project root is deferred", root, npmEnv("app", "1.0.0", ""), DeferRoot, "", ""},
		{"denied in allowScripts", nm("node_modules/core-js"), npmEnv("core-js", "3.0.0", "sha512-corejs"), SkipDenied, "node_modules/core-js", ""},

		// Refusals.
		{"a fake name", nm("node_modules/esbuild"), npmEnv("left-pad", "0.25.0", "sha512-esbuild"), Refuse, "", `npm_package_name="left-pad"`},
		{"a fake version", nm("node_modules/esbuild"), npmEnv("esbuild", "0.18.0", "sha512-esbuild"), Refuse, "", `npm_package_version="0.18.0"`},
		{"a fake integrity", nm("node_modules/esbuild"), npmEnv("esbuild", "0.25.0", "sha512-other"), Refuse, "", `npm_package_integrity="sha512-other"`},
		{"integrity missing where the lockfile has one", nm("node_modules/esbuild"), npmEnv("esbuild", "0.25.0", ""), Refuse, "", "npm_package_integrity"},
		{"integrity null where the lockfile has one", nm("node_modules/esbuild"), npmEnv("esbuild", "0.25.0", "null"), Refuse, "", "npm_package_integrity"},
		{"integrity where the lockfile has none", nm("node_modules/@scope/addon"), npmEnv("@scope/addon", "1.0.0", "sha512-x"), Refuse, "", "npm_package_integrity"},
		{"the top-level package's identity in the nested folder", nm("node_modules/vite/node_modules/esbuild"), npmEnv("esbuild", "0.25.0", "sha512-esbuild"), Refuse, "", "npm_package_version"},
		{"a denied package with a fake identity is refused, not skipped", nm("node_modules/core-js"), npmEnv("core-js", "3.0.0", "sha512-x"), Refuse, "", "npm_package_integrity"},
		{"a package without scripts", nm("node_modules/plain"), npmEnv("plain", "1.0.0", ""), Refuse, "", "isn't a package with install scripts"},
		{"a subfolder of a package", nm("node_modules/esbuild/lib"), npmEnv("esbuild", "0.25.0", "sha512-esbuild"), Refuse, "", "isn't a package with install scripts"},
		{"node_modules itself", nm("node_modules"), npmEnv("esbuild", "0.25.0", "sha512-esbuild"), Refuse, "", "isn't a package with install scripts"},
		{"a folder in the project", nm("src"), npmEnv("esbuild", "0.25.0", "sha512-esbuild"), Refuse, "", "isn't a package with install scripts"},
		{"outside the project", "/home/dev/other/node_modules/esbuild", npmEnv("esbuild", "0.25.0", "sha512-esbuild"), Refuse, "", "outside the project"},
		{"a sibling with the project's name as prefix", "/home/dev/app2/node_modules/esbuild", npmEnv("esbuild", "0.25.0", "sha512-esbuild"), Refuse, "", "outside the project"},
		{"climbing back in with ..", "/home/dev/app/node_modules/../node_modules/esbuild/../../../app/node_modules/esbuild", npmEnv("esbuild", "0.25.0", "sha512-esbuild"), Run, "node_modules/esbuild", ""},
		{"the parent folder", "/home/dev", npmEnv("esbuild", "0.25.0", "sha512-esbuild"), Refuse, "", "outside the project"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := testPlan().Identify(tt.wd, tt.env)
			if got.Action != tt.action {
				t.Fatalf("action %v, want %v (reason %q)", got.Action, tt.action, got.Reason)
			}
			if got.Package.Path != tt.path {
				t.Errorf("package %q, want %q", got.Package.Path, tt.path)
			}
			if tt.action == Refuse && !strings.Contains(got.Reason, tt.reason) {
				t.Errorf("reason %q doesn't mention %q", got.Reason, tt.reason)
			}
		})
	}
}

// The permissions handed on are the ones of the package at that path.
func TestIdentifyCarriesThatPackagesPermissions(t *testing.T) {
	got := testPlan().Identify("/home/dev/app/node_modules/esbuild", npmEnv("esbuild", "0.25.0", "sha512-esbuild"))
	if len(got.Package.Permissions.Network) != 1 || got.Package.Status != "approved" {
		t.Errorf("got %+v", got.Package)
	}
	nested := testPlan().Identify("/home/dev/app/node_modules/vite/node_modules/esbuild", npmEnv("esbuild", "0.18.0", "sha512-old"))
	if len(nested.Package.Permissions.Network) != 0 || nested.Package.Status != "new" {
		t.Errorf("the nested esbuild got the top-level one's permissions: %+v", nested.Package)
	}
}

func TestWriteRead(t *testing.T) {
	dir := t.TempDir()
	p := testPlan()
	p.Hardening, p.ScriptTimeoutSeconds = true, 600
	path, err := Write(dir, p)
	if err != nil {
		t.Fatal(err)
	}
	if path != filepath.Join(dir, FileName) {
		t.Errorf("path %q", path)
	}
	got, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.ProjectDir != p.ProjectDir || !got.Hardening || got.ScriptTimeoutSeconds != 600 || len(got.Packages) != len(p.Packages) {
		t.Errorf("round trip: %+v", got)
	}
	if pkg, ok := got.Lookup("node_modules/core-js"); !ok || !pkg.DeniedByNPM {
		t.Errorf("core-js: %+v %v", pkg, ok)
	}
}

func TestReadRefusesIncompletePlans(t *testing.T) {
	dir := t.TempDir()
	for name, p := range map[string]*Plan{
		"no project": {NodeDir: "/usr/bin", RunLog: "/tmp/run/run.log"},
		"no node":    {ProjectDir: "/home/dev/app", RunLog: "/tmp/run/run.log"},
		"no run log": {ProjectDir: "/home/dev/app", NodeDir: "/usr/bin"},
	} {
		path, err := Write(dir, p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Read(path); err == nil {
			t.Errorf("%s: Read accepted it", name)
		}
	}
	if _, err := Read(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("Read accepted a missing file")
	}
}
