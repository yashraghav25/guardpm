package run

import (
	"encoding/json"
	"io"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/yashraghav25/guardpm/internal/doctor"
)

// ---- a fake project + machine ------------------------------------------------------

type npmCall struct {
	args, env []string
}

type fakeEnv struct {
	before, after fstest.MapFS // the project before and after `npm ci`
	fetched       bool
	symlinkNM     bool
	report        doctor.Report
	npmExit       int
	npmErr        error
	calls         []npmCall
	environ       []string
}

func newFake() *fakeEnv {
	return &fakeEnv{
		before:  fstest.MapFS{},
		after:   fstest.MapFS{},
		report:  doctor.Report{Results: []doctor.Result{{Name: "Platform", Status: doctor.OK}}},
		environ: []string{"PATH=/usr/bin", "HOME=/home/dev"},
	}
}

// lock writes package.json + package-lock.json into both views, and the
// installed package.json files (with binding.gyp where asked) into "after".
func (f *fakeEnv) lock(root map[string]any, pkgs map[string]map[string]any, installed map[string]map[string]any) {
	rootJSON, _ := json.Marshal(root)
	all := map[string]any{"": map[string]any{}}
	for k, v := range pkgs {
		all[k] = v
	}
	lockJSON, _ := json.Marshal(map[string]any{"lockfileVersion": 3, "packages": all})
	for _, m := range []fstest.MapFS{f.before, f.after} {
		m["package.json"] = &fstest.MapFile{Data: rootJSON}
		m["package-lock.json"] = &fstest.MapFile{Data: lockJSON}
	}
	f.after["node_modules/.package-lock.json"] = &fstest.MapFile{Data: []byte("{}")}
	for path, manifest := range installed {
		gyp, _ := manifest["binding.gyp"].(bool)
		delete(manifest, "binding.gyp")
		data, _ := json.Marshal(manifest)
		f.after[path+"/package.json"] = &fstest.MapFile{Data: data}
		if gyp {
			f.after[path+"/binding.gyp"] = &fstest.MapFile{Data: []byte("{}")}
		}
	}
}

type symlinkInfo struct{ fs.FileInfo }

func (symlinkInfo) Mode() fs.FileMode  { return fs.ModeSymlink | 0o777 }
func (symlinkInfo) Name() string       { return "node_modules" }
func (symlinkInfo) Size() int64        { return 0 }
func (symlinkInfo) ModTime() time.Time { return time.Time{} }
func (symlinkInfo) IsDir() bool        { return false }
func (symlinkInfo) Sys() any           { return nil }

func (f *fakeEnv) env() Env {
	return Env{
		FS: func() fs.FS {
			if f.fetched {
				return f.after
			}
			return f.before
		},
		Lstat: func(name string) (fs.FileInfo, error) {
			if name == "node_modules" && f.symlinkNM {
				return symlinkInfo{}, nil
			}
			return nil, fs.ErrNotExist
		},
		Doctor: func() doctor.Report { return f.report },
		Npm: func(args, env []string, stdout, stderr io.Writer) (int, error) {
			f.calls = append(f.calls, npmCall{args: args, env: env})
			if f.npmErr == nil && f.npmExit == 0 {
				f.fetched = true
				io.WriteString(stdout, "added N packages\n")
			}
			return f.npmExit, f.npmErr
		},
		Environ: f.environ,
	}
}

func (f *fakeEnv) run(t *testing.T) (Outcome, string, string) {
	t.Helper()
	var out, errb strings.Builder
	o := CI(f.env(), &out, &errb)
	// The M8 review focus: no npm call may ever run package code.
	for _, c := range f.calls {
		assertNoScripts(t, c)
	}
	return o, out.String(), errb.String()
}

func assertNoScripts(t *testing.T, c npmCall) {
	t.Helper()
	if !slices.Contains(c.args, "--ignore-scripts") {
		t.Errorf("npm %v: missing --ignore-scripts", c.args)
	}
	forced := false
	for _, kv := range c.env {
		name, val, _ := strings.Cut(kv, "=")
		if strings.EqualFold(name, "npm_config_ignore_scripts") || strings.EqualFold(name, "npm_config_ignore-scripts") {
			if name != "npm_config_ignore_scripts" || val != "true" {
				t.Errorf("npm env has %q; only npm_config_ignore_scripts=true may be present", kv)
			}
			forced = true
		}
	}
	if !forced {
		t.Error("npm env doesn't force npm_config_ignore_scripts=true")
	}
}

// ---- tests ---------------------------------------------------------------------------

func TestFetchThenReportPendingScripts(t *testing.T) {
	f := newFake()
	f.lock(
		map[string]any{"name": "app", "scripts": map[string]string{"prepare": "husky"}},
		map[string]map[string]any{
			"node_modules/plain":   {"version": "1.0.0"},
			"node_modules/esbuild": {"version": "0.25.0", "hasInstallScript": true},
			"node_modules/addon":   {"version": "1.0.0"}, // binding.gyp only: invisible before fetch
		},
		map[string]map[string]any{
			"node_modules/plain":   {"name": "plain", "version": "1.0.0"},
			"node_modules/esbuild": {"name": "esbuild", "version": "0.25.0", "scripts": map[string]string{"postinstall": "node install.js"}},
			"node_modules/addon":   {"name": "addon", "version": "1.0.0", "binding.gyp": true},
		},
	)
	o, out, errOut := f.run(t)
	if o != Incomplete {
		t.Fatalf("outcome %v, want Incomplete; stderr: %s", o, errOut)
	}
	if len(f.calls) != 1 || !slices.Equal(f.calls[0].args, []string{"ci", "--ignore-scripts"}) {
		t.Errorf("npm calls = %+v, want exactly `npm ci --ignore-scripts`", f.calls)
	}
	for _, s := range []string{
		"fetching packages with `npm ci --ignore-scripts` (no package code runs)",
		"added N packages", // npm's own output is shown
		"fetched 3 packages; no package code ran.",
		"2 packages have install scripts",
		"esbuild@0.25.0", "postinstall",
		"addon@1.0.0", "install (node-gyp rebuild)", // found only after fetching (spec D4)
		"Your project's own scripts (prepare) haven't run either",
		"This install is incomplete",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("output doesn't contain %q:\n%s", s, out)
		}
	}
}

func TestNothingToRunIsOK(t *testing.T) {
	f := newFake()
	f.lock(map[string]any{"name": "app"},
		map[string]map[string]any{"node_modules/plain": {"version": "1.0.0"}},
		map[string]map[string]any{"node_modules/plain": {"name": "plain", "version": "1.0.0"}})
	o, out, _ := f.run(t)
	if o != OK || !strings.Contains(out, "Done: no install scripts needed to run.") {
		t.Errorf("outcome %v, output:\n%s", o, out)
	}
}

func TestOnlyDeniedScriptsIsOK(t *testing.T) {
	f := newFake()
	f.lock(map[string]any{"name": "app", "allowScripts": map[string]any{"esbuild": false}},
		map[string]map[string]any{"node_modules/esbuild": {"version": "0.25.0", "hasInstallScript": true}},
		map[string]map[string]any{"node_modules/esbuild": {"name": "esbuild", "version": "0.25.0", "scripts": map[string]string{"postinstall": "x"}}})
	o, out, _ := f.run(t)
	if o != OK {
		t.Errorf("outcome %v; scripts the user denied aren't pending", o)
	}
	if !strings.Contains(out, "Skipped on purpose") || !strings.Contains(out, "esbuild@0.25.0") {
		t.Errorf("denied package not reported:\n%s", out)
	}
}

func TestRefusalsChangeNothing(t *testing.T) {
	tests := []struct {
		name   string
		setup  func(*fakeEnv)
		stderr string
	}{
		{"out-of-scope project", func(f *fakeEnv) {
			f.lock(map[string]any{"name": "app", "workspaces": []string{"a"}}, nil, nil)
		}, "workspaces"},
		{"no lockfile", func(f *fakeEnv) {
			f.before["package.json"] = &fstest.MapFile{Data: []byte(`{"name":"app"}`)}
		}, "no package-lock.json"},
		{"node_modules is a symlink", func(f *fakeEnv) {
			f.lock(map[string]any{"name": "app"}, nil, nil)
			f.symlinkNM = true
		}, "node_modules is a symlink"},
		{"machine can't sandbox", func(f *fakeEnv) {
			f.lock(map[string]any{"name": "app"}, nil, nil)
			f.report = doctor.Report{Results: []doctor.Result{{
				Name: "User namespaces", Status: doctor.Fail, Detail: "bwrap could not start",
				Cause: "AppArmor restriction", Fix: "sudo guardpm setup",
			}}}
		}, "sudo guardpm setup"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFake()
			tt.setup(f)
			o, out, errOut := f.run(t)
			if o != EnvError {
				t.Errorf("outcome %v, want EnvError", o)
			}
			if !strings.Contains(errOut, tt.stderr) {
				t.Errorf("stderr doesn't mention %q:\n%s", tt.stderr, errOut)
			}
			if len(f.calls) != 0 {
				t.Errorf("npm ran despite the refusal: %+v (stdout: %s)", f.calls, out)
			}
		})
	}
}

func TestDoctorWarningsDontBlock(t *testing.T) {
	f := newFake()
	f.lock(map[string]any{"name": "app"}, nil, nil)
	f.report = doctor.Report{Results: []doctor.Result{{Name: "Inner hardening", Status: doctor.Warn, Detail: "bubblewrap 0.6.1"}}}
	o, _, errOut := f.run(t)
	if o != OK || !strings.Contains(errOut, "warning") || !strings.Contains(errOut, "Inner hardening") {
		t.Errorf("outcome %v, stderr:\n%s", o, errOut)
	}
}

func TestNpmFailures(t *testing.T) {
	t.Run("npm exits non-zero", func(t *testing.T) {
		f := newFake()
		f.lock(map[string]any{"name": "app"}, nil, nil)
		f.npmExit = 1
		o, _, errOut := f.run(t)
		if o != EnvError || !strings.Contains(errOut, "failed with exit code 1") || !strings.Contains(errOut, "No package code ran") {
			t.Errorf("outcome %v, stderr:\n%s", o, errOut)
		}
	})
	t.Run("npm can't start", func(t *testing.T) {
		f := newFake()
		f.lock(map[string]any{"name": "app"}, nil, nil)
		f.npmErr = errNoNpm
		o, _, errOut := f.run(t)
		if o != EnvError || !strings.Contains(errOut, "npm not found") {
			t.Errorf("outcome %v, stderr:\n%s", o, errOut)
		}
	})
}

func TestNpmNoScriptsOverridesTheUsersEnvironment(t *testing.T) {
	environ := []string{
		"PATH=/usr/bin",
		"npm_config_ignore_scripts=false",
		"NPM_CONFIG_IGNORE_SCRIPTS=false",
		"npm_config_ignore-scripts=0",
		"npm_config_registry=https://registry.example/", // the user's config is kept
	}
	original := slices.Clone(environ)
	args, env := npmNoScripts(environ, "ci")
	assertNoScripts(t, npmCall{args: args, env: env})
	if !slices.Equal(environ, original) {
		t.Error("npmNoScripts modified its input")
	}
	if !slices.Contains(env, "npm_config_registry=https://registry.example/") || !slices.Contains(env, "PATH=/usr/bin") {
		t.Errorf("the rest of the user's environment must be kept: %v", env)
	}
	if !slices.Equal(args, []string{"ci", "--ignore-scripts"}) {
		t.Errorf("args = %v", args)
	}
}
