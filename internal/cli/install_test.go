package cli

import (
	"context"
	"io"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/yashraghav25/guardpm/internal/doctor"
	pipeline "github.com/yashraghav25/guardpm/internal/run"
)

// The M26 review focus: nothing but package specs reaches npm. Every
// npm option is refused before anything runs, wherever it's put.
func TestInstallRefusesAnythingButSpecs(t *testing.T) {
	dir := t.TempDir()
	savedWd, savedEnv := getwd, newRunEnv
	t.Cleanup(func() { getwd, newRunEnv = savedWd, savedEnv })
	getwd = func() (string, error) { return dir, nil }
	newRunEnv = func(string) pipeline.Env {
		t.Fatal("the pipeline started: npm would have run")
		return pipeline.Env{}
	}
	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{"--foreground-scripts", "left-pad"}, `"--foreground-scripts" isn't one of guardpm's options, and guardpm passes nothing but package names to npm`},
		{[]string{"left-pad", "--ignore-scripts=false"}, `"--ignore-scripts=false" isn't one of guardpm's options`},
		{[]string{"left-pad", "--script-shell=/bin/bash"}, `"--script-shell=/bin/bash" isn't one of guardpm's options`},
		{[]string{"-g", "left-pad"}, `"-g" isn't one of guardpm's options`},
		{[]string{"--plan", "left-pad"}, `"--plan" isn't one of guardpm's options`},
		{[]string{"--", "--foreground-scripts"}, `"--foreground-scripts" looks like an option, not a package`},
		{[]string{"git+https://github.com/x/y.git"}, "a git dependency"},
		{[]string{"x/y"}, "a GitHub repository"},
		{[]string{"../folder"}, "a local folder"},
		{[]string{"--frozen-policy"}, "name the packages to add"},
		{nil, "name the packages to add"},
	} {
		var out, errb strings.Builder
		if code := runInstall(tt.args, &out, &errb); code != ExitEnvUsage || !strings.Contains(errb.String(), tt.want) {
			t.Errorf("install %v: exit %d, stderr %q, want %q", tt.args, code, errb.String(), tt.want)
		}
	}
}

// ci takes no packages.
func TestCITakesNoPackages(t *testing.T) {
	var out, errb strings.Builder
	if code := runCI([]string{"left-pad"}, &out, &errb); code != ExitEnvUsage || !strings.Contains(errb.String(), `unknown argument "left-pad"`) {
		t.Errorf("exit %d, stderr %q", code, errb.String())
	}
}

// From the command line to npm: the specs, as given, after "--", and
// --ignore-scripts before it; nothing else.
func TestInstallCallsNpmWithSpecsOnly(t *testing.T) {
	dir := t.TempDir()
	savedWd, savedEnv := getwd, newRunEnv
	t.Cleanup(func() { getwd, newRunEnv = savedWd, savedEnv })
	getwd = func() (string, error) { return dir, nil }
	var calls [][]string
	newRunEnv = func(d string) pipeline.Env {
		e := pipeline.System(d)
		e.FS = func() fs.FS {
			return fstest.MapFS{
				"package.json":      {Data: []byte(`{"name":"app"}`)},
				"package-lock.json": {Data: []byte(`{"lockfileVersion":3,"packages":{"":{}}}`)},
			}
		}
		e.Doctor = func() doctor.Report { return doctor.Report{} }
		e.Npm = func(_ context.Context, args, _ []string, _, _ io.Writer) (int, error) {
			calls = append(calls, args)
			return 1, nil // stop here
		}
		return e
	}
	var out, errb strings.Builder
	code := runInstall([]string{"--frozen-policy", "left-pad@1.3.0", "--script-timeout", "30s", "--", "@scope/x"}, &out, &errb)
	want := []string{"install", "--ignore-scripts", "--", "left-pad@1.3.0", "@scope/x"}
	if code != ExitEnvUsage || len(calls) != 1 || !slices.Equal(calls[0], want) {
		t.Errorf("exit %d, npm calls %v, want %v\n%s", code, calls, want, errb.String())
	}
}
