package cli

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/internal/doctor"
	"github.com/yashraghav25/guardpm/internal/lockfile"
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
				e.Npm = func(_, _ []string, _, _ io.Writer) (int, error) { return npmExit, nil }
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

func TestWritePlan(t *testing.T) {
	inv := lockfile.Inventory{
		LockfileName: "package-lock.json", LockfileVersion: 3, Installed: true,
		Packages: []lockfile.Package{
			{Path: "node_modules/plain", Name: "plain", Version: "1.0.0"},
			{Path: "node_modules/esbuild", Name: "esbuild", Version: "0.25.0", Scripted: true, Reason: "lockfile", Events: []string{"postinstall"}},
			{Path: "node_modules/addon", Name: "addon", Version: "1.0.0", Scripted: true, Reason: "binding.gyp", Events: []string{"install (node-gyp rebuild)"}, Optional: true},
			{Path: "node_modules/a/node_modules/esbuild", Name: "esbuild", Version: "0.18.0", Scripted: true, Reason: "lockfile", Events: []string{"postinstall"}},
			{Path: "node_modules/denied", Name: "denied", Version: "2.0.0", Scripted: true, Reason: "lockfile", DeniedByNPM: true},
		},
		RootScripts: []string{"postinstall", "prepare"},
	}
	var b strings.Builder
	writePlan(&b, inv)

	// Column widths come from tabwriter, so check content, not spacing.
	out := b.String()
	for _, s := range []string{
		"package-lock.json: lockfile v3, 5 packages, 4 with install scripts.",
		"esbuild@0.25.0", "postinstall",
		"addon@1.0.0", "install (node-gyp rebuild)", "binding.gyp only; not flagged in the lockfile; optional",
		"esbuild@0.18.0 (node_modules/a/node_modules/esbuild)",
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
	var b strings.Builder
	writePlan(&b, lockfile.Inventory{LockfileName: "package-lock.json", LockfileVersion: 3})
	if !strings.Contains(b.String(), "No dependency install scripts would run.") ||
		!strings.Contains(b.String(), "node_modules isn't installed") {
		t.Errorf("not-installed plan:\n%s", b.String())
	}

	b.Reset()
	writePlan(&b, lockfile.Inventory{LockfileName: "package-lock.json", LockfileVersion: 3, Installed: true,
		Packages: []lockfile.Package{{Path: "node_modules/x", Name: "x", Version: "1.0.0", Stale: true}}})
	if !strings.Contains(b.String(), "1 package in node_modules doesn't match") {
		t.Errorf("stale plan:\n%s", b.String())
	}
}
