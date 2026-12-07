package cli

import (
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/internal/sandbox"
)

// The shim's pass-through (exec of /bin/sh) replaces the process, so it's
// covered end to end; these check every path that returns.

func TestShimRefusesAnythingButNpmsCallShape(t *testing.T) {
	t.Setenv(sandbox.ProjectEnv, t.TempDir())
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
	t.Setenv(sandbox.ProjectEnv, "")
	code, _, stderr := run("__shim", "-c", "echo hi")
	if code != ExitEnvUsage || !strings.Contains(stderr, "outside guardpm's outer sandbox") {
		t.Errorf("code %d, stderr %q", code, stderr)
	}
}

func TestShimDefersTheProjectsOwnScripts(t *testing.T) {
	project := t.TempDir()
	t.Chdir(project)
	t.Setenv(sandbox.ProjectEnv, project)
	t.Setenv("npm_lifecycle_event", "postinstall")
	code, stdout, stderr := run("__shim", "-c", "touch should-not-exist")
	if code != ExitOK || stdout != "" || !strings.Contains(stderr, `deferring your project's own "postinstall" script`) {
		t.Errorf("code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}
