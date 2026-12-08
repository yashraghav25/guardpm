package cli

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/internal/decide"
	"github.com/yashraghav25/guardpm/internal/doctor"
	"github.com/yashraghav25/guardpm/internal/lockfile"
	"github.com/yashraghav25/guardpm/internal/policy"
	pipeline "github.com/yashraghav25/guardpm/internal/run"
)

func inProject(t *testing.T, files map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	saved := getwd
	t.Cleanup(func() { getwd = saved })
	getwd = func() (string, error) { return dir, nil }
}

func TestCIPlanExitCodes(t *testing.T) {
	t.Run("plan of a valid project", func(t *testing.T) {
		inProject(t, map[string]string{
			"package.json":      `{"name":"app","version":"1.0.0"}`,
			"package-lock.json": `{"lockfileVersion":3,"packages":{"":{},"node_modules/x":{"version":"1.0.0","hasInstallScript":true}}}`,
		})
		code, stdout, stderr := run("ci", "--plan")
		if code != ExitOK || stderr != "" || !strings.Contains(stdout, "x@1.0.0") {
			t.Errorf("code %d, stdout %q, stderr %q", code, stdout, stderr)
		}
	})
	t.Run("out of scope", func(t *testing.T) {
		inProject(t, map[string]string{"package.json": `{"name":"app"}`})
		code, stdout, stderr := run("ci", "--plan")
		if code != ExitEnvUsage || stdout != "" || !strings.Contains(stderr, "no package-lock.json") {
			t.Errorf("code %d, stdout %q, stderr %q", code, stdout, stderr)
		}
	})
	t.Run("install maps run outcomes to exit codes", func(t *testing.T) {
		inProject(t, map[string]string{
			"package.json":      `{"name":"app","version":"1.0.0"}`,
			"package-lock.json": `{"lockfileVersion":3,"packages":{"":{}}}`,
		})
		saved := newRunEnv
		t.Cleanup(func() { newRunEnv = saved })
		for npmExit, wantCode := range map[int]int{0: ExitOK, 1: ExitEnvUsage} {
			newRunEnv = func(dir string) pipeline.Env {
				e := pipeline.System(dir)
				e.Doctor = func() doctor.Report { return doctor.Report{} }
				e.Npm = func(_ context.Context, _, _ []string, _, _ io.Writer) (int, error) { return npmExit, nil }
				return e
			}
			if code, _, stderr := run("ci"); code != wantCode {
				t.Errorf("npm exit %d: guardpm exit %d, want %d; stderr %q", npmExit, code, wantCode, stderr)
			}
		}
	})
	t.Run("unknown argument", func(t *testing.T) {
		code, _, stderr := run("ci", "--frozen")
		if code != ExitEnvUsage || !strings.Contains(stderr, "unknown argument") {
			t.Errorf("code %d, stderr %q", code, stderr)
		}
	})
}

// --frozen-policy reaches the run: a pin for a package that's no longer
// installed is pruned normally, but under --frozen-policy the install fails
// and the file stays byte for byte as it was (spec D5).
func TestCIFrozenPolicy(t *testing.T) {
	pol := policy.New()
	pol.AddPin("gone", policy.Pin{Version: "1.0.0", Integrity: "sha512-" + strings.Repeat("A", 86) + "=="})
	data, err := policy.Marshal(pol)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		args       []string
		wantCode   int
		wantPruned bool
	}{
		{[]string{"ci", "--frozen-policy"}, ExitBlocked, false},
		{[]string{"ci"}, ExitOK, true},
	} {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			inProject(t, map[string]string{
				"package.json":      `{"name":"app","version":"1.0.0"}`,
				"package-lock.json": `{"lockfileVersion":3,"packages":{"":{}}}`,
				policy.FileName:     string(data),
			})
			dir, _ := getwd()
			saved := newRunEnv
			t.Cleanup(func() { newRunEnv = saved })
			newRunEnv = func(dir string) pipeline.Env {
				e := pipeline.System(dir)
				e.Doctor = func() doctor.Report { return doctor.Report{} }
				e.Npm = func(_ context.Context, _, _ []string, _, _ io.Writer) (int, error) { return 0, nil }
				return e
			}
			code, stdout, stderr := run(tt.args...)
			if code != tt.wantCode {
				t.Fatalf("exit %d, want %d\nstdout: %s\nstderr: %s", code, tt.wantCode, stdout, stderr)
			}
			after, err := os.ReadFile(filepath.Join(dir, policy.FileName))
			if err != nil {
				t.Fatal(err)
			}
			if pruned := !strings.Contains(string(after), `"gone"`); pruned != tt.wantPruned {
				t.Errorf("pruned = %v, want %v; policy now:\n%s", pruned, tt.wantPruned, after)
			}
			if !tt.wantPruned && string(after) != string(data) {
				t.Error("--frozen-policy changed the file")
			}
			// The report wraps its lines: compare words.
			flat := strings.Join(strings.Fields(stdout), " ")
			if !tt.wantPruned && !strings.Contains(flat, "guardpm.policy.json would change (removed pins no longer installed: gone@1.0.0), but --frozen-policy left it untouched") {
				t.Errorf("stdout: %s", stdout)
			}
		})
	}
}

func planText(inv lockfile.Inventory, pol *policy.Policy, exists bool) string {
	var b strings.Builder
	writePlan(&b, inv, decide.Decide(inv, pol), exists, len(pol.Packages))
	return b.String()
}

func TestWritePlan(t *testing.T) {
	inv := lockfile.Inventory{
		LockfileName: "package-lock.json", LockfileVersion: 3, Installed: true,
		Packages: []lockfile.Package{
			{Path: "node_modules/plain", Name: "plain", Version: "1.0.0"},
			{Path: "node_modules/esbuild", Name: "esbuild", Version: "0.25.0", Integrity: "sha512-E25", Scripted: true, Reason: "lockfile", Events: []string{"postinstall"}},
			{Path: "node_modules/addon", Name: "addon", Version: "1.0.0", Integrity: "sha512-A1", Scripted: true, Reason: "binding.gyp", Events: []string{"install (node-gyp rebuild)"}, Optional: true},
			{Path: "node_modules/a/node_modules/esbuild", Name: "esbuild", Version: "0.18.0", Integrity: "sha512-E18", Scripted: true, Reason: "lockfile", Events: []string{"postinstall"}},
			{Path: "node_modules/sharp", Name: "sharp", Version: "0.34.2", Integrity: "sha512-NEW", Scripted: true, Reason: "lockfile", Events: []string{"install"}},
			{Path: "node_modules/denied", Name: "denied", Version: "2.0.0", Integrity: "sha512-D", Scripted: true, Reason: "lockfile", DeniedByNPM: true},
		},
		RootScripts: []string{"postinstall", "prepare"},
	}
	pol := policy.New()
	pol.AddPin("esbuild", policy.Pin{Version: "0.25.0", Integrity: "sha512-E25"})
	pol.Grant("esbuild", policy.Permissions{Network: []string{"registry.npmjs.org"}})
	pol.AddPin("sharp", policy.Pin{Version: "0.34.2", Integrity: "sha512-OLD"})
	pol.Grant("sharp", policy.Permissions{BuildTools: true})

	// Column widths come from tabwriter, so check content, not spacing.
	out := planText(inv, pol, true)
	for _, s := range []string{
		"package-lock.json: lockfile v3, 6 packages, 5 with install scripts.",
		"guardpm.policy.json: 2 packages approved.",
		"(1 approved, 2 changed, 1 new)",
		"STATUS", "RUNS WITH",
		"esbuild@0.25.0", "approved", "network: registry.npmjs.org",
		"esbuild@0.18.0 (node_modules/a/node_modules/esbuild)", "changed from 0.25.0",
		"addon@1.0.0", "install (node-gyp rebuild)", "new", "binding.gyp only; not flagged in the lockfile; optional",
		"sharp@0.34.2", "changed: 0.34.2 with different contents", "buildTools", "SAME VERSION, DIFFERENT CONTENTS",
		"The sandbox running npm itself gets all of these combined (spec D3): network: registry.npmjs.org; buildTools",
		"Skipped, because your package.json allowScripts denies them (spec D16):\n  denied@2.0.0",
		"Your project's own scripts, run unsandboxed after the dependencies (spec D3): postinstall, prepare",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("plan doesn't contain %q:\n%s", s, out)
		}
	}
	if strings.Contains(out, "plain@1.0.0") {
		t.Error("a package without scripts is listed")
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasSuffix(line, " ") {
			t.Errorf("trailing whitespace: %q", line)
		}
	}
	if strings.Contains(out, "Note:") {
		t.Error("no note expected for an up-to-date install")
	}
}

func TestWritePlanNotes(t *testing.T) {
	out := planText(lockfile.Inventory{LockfileName: "package-lock.json", LockfileVersion: 3}, policy.New(), false)
	for _, s := range []string{
		"No dependency install scripts would run.",
		"node_modules isn't installed",
		"No guardpm.policy.json yet: every package with install scripts is new and would run with no permissions",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("plan doesn't contain %q:\n%s", s, out)
		}
	}

	out = planText(lockfile.Inventory{LockfileName: "package-lock.json", LockfileVersion: 3, Installed: true,
		Packages: []lockfile.Package{{Path: "node_modules/x", Name: "x", Version: "1.0.0", Stale: true}}}, policy.New(), true)
	if !strings.Contains(out, "1 package in node_modules doesn't match") {
		t.Errorf("stale plan:\n%s", out)
	}
}

func TestCIPlanRefusesAnInvalidPolicy(t *testing.T) {
	inProject(t, map[string]string{
		"package.json":        `{"name":"app","version":"1.0.0"}`,
		"package-lock.json":   `{"lockfileVersion":3,"packages":{"":{}}}`,
		"guardpm.policy.json": `{"schemaVersion":1,"packages":{},"typo":1}`,
	})
	code, _, stderr := run("ci", "--plan")
	if code != ExitEnvUsage || !strings.Contains(stderr, "typo: unknown field") {
		t.Errorf("code %d, stderr %q", code, stderr)
	}
}
