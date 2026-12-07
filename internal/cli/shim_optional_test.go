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

// npm ci stops an optional package's scripts at its first failure. npm
// rebuild, told the failure "succeeded" (the shim exits 0, spec D17), would
// go on to its next event, so the shim skips it (M15). Running a script needs
// bwrap, so the failure itself is covered end to end.
func TestShimSkipsTheRestOfAFailedOptionalPackage(t *testing.T) {
	project := t.TempDir()
	os.MkdirAll(filepath.Join(project, "node_modules/opt"), 0o755)
	runDir := t.TempDir()
	runLog, err := runlog.Create(runDir)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := runplan.Write(runDir, &runplan.Plan{
		ProjectDir: project, NodeDir: "/usr/bin", RunLog: runLog,
		Packages: []runplan.Package{{Path: "node_modules/opt", Name: "opt", Version: "1.0.0", Integrity: "sha512-opt", Optional: true, Status: "new"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(sandbox.PlanEnv, plan)
	t.Chdir(filepath.Join(project, "node_modules/opt"))
	setIdentity(t, "opt", "1.0.0", "sha512-opt")
	runlog.Append(runLog, runlog.Entry{Path: "node_modules/opt", Name: "opt", Version: "1.0.0", Event: "install", Action: runlog.OptionalFailed, ExitCode: 1})

	t.Setenv("npm_lifecycle_event", "postinstall")
	code, _, stderr := run("__shim", "-c", "touch should-not-exist")
	if code != ExitOK || !strings.Contains(stderr, "skipping opt@1.0.0 postinstall: an earlier script of this optional dependency failed") {
		t.Errorf("code %d, stderr %q", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(project, "node_modules/opt/should-not-exist")); !os.IsNotExist(err) {
		t.Error("the script ran")
	}
	entries, err := runlog.Read(runLog)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[1].Event != "postinstall" || entries[1].Action != runlog.OptionalFailed || entries[1].Reason == "" {
		t.Errorf("run log = %+v", entries)
	}
}
