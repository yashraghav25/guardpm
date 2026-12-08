package run

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/yashraghav25/guardpm/internal/decoy"
	"github.com/yashraghav25/guardpm/internal/lockfile"
	"github.com/yashraghav25/guardpm/internal/sandbox"
)

// M24: the project's own scripts (spec D3, phase 5).

// The M24 review focus, the order: the calls run exactly the events npm ci
// would, in its order, each once, and no hook npm ci wouldn't run.
func TestRootCalls(t *testing.T) {
	type call struct {
		args, events []string
	}
	for _, tt := range []struct {
		name    string
		scripts map[string]string
		gyp     bool
		want    []call
	}{
		{"everything", map[string]string{"preinstall": "a", "install": "b", "postinstall": "c", "prepublish": "d", "preprepare": "e", "prepare": "f", "postprepare": "g", "test": "jest"}, false, []call{
			{[]string{"run-script", "install"}, []string{"preinstall", "install", "postinstall"}},
			{[]string{"run-script", "prepublish"}, []string{"prepublish"}},
			{[]string{"run-script", "prepare"}, []string{"preprepare", "prepare", "postprepare"}},
		}},
		{"no install: each alone", map[string]string{"preinstall": "a", "postinstall": "c"}, false, []call{
			{[]string{"run-script", "preinstall"}, []string{"preinstall"}},
			{[]string{"run-script", "postinstall"}, []string{"postinstall"}},
		}},
		{"husky", map[string]string{"prepare": "husky"}, false, []call{
			{[]string{"run-script", "prepare"}, []string{"prepare"}},
		}},
		{"no prepare: its hooks alone", map[string]string{"preprepare": "e", "postprepare": "g"}, false, []call{
			{[]string{"run-script", "preprepare"}, []string{"preprepare"}},
			{[]string{"run-script", "postprepare"}, []string{"postprepare"}},
		}},
		{"a hook npm ci never runs is kept out", map[string]string{"postinstall": "c", "prepostinstall": "x", "postpostinstall": "y"}, false, []call{
			{[]string{"run-script", "postinstall", "--ignore-scripts"}, []string{"postinstall"}},
		}},
		{"implicit node-gyp first", map[string]string{"postinstall": "c", "prepare": "f"}, true, []call{
			{[]string{"exec", "--call", "node-gyp rebuild"}, []string{lockfile.ImplicitInstall}},
			{[]string{"run-script", "postinstall"}, []string{"postinstall"}},
			{[]string{"run-script", "prepare"}, []string{"prepare"}},
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			events := rootEventsOf(t, tt.scripts, tt.gyp)
			var got []call
			var flat []string
			for _, c := range rootCalls(tt.scripts, events) {
				got = append(got, call{c.args, c.events})
				flat = append(flat, c.events...)
			}
			if !slices.EqualFunc(got, tt.want, func(a, b call) bool {
				return slices.Equal(a.args, b.args) && slices.Equal(a.events, b.events)
			}) {
				t.Errorf("calls\n got %v\nwant %v", got, tt.want)
			}
			if !slices.Equal(flat, events) {
				t.Errorf("the calls run %v, but npm ci runs %v", flat, events)
			}
		})
	}
}

// rootEventsOf is the inventory's RootScripts for a project with scripts.
func rootEventsOf(t *testing.T, scripts map[string]string, gyp bool) []string {
	t.Helper()
	f := newFake()
	f.lock(map[string]any{"name": "app", "scripts": scripts}, map[string]map[string]any{}, nil)
	if gyp {
		f.before["binding.gyp"] = &fstest.MapFile{Data: []byte("{}")}
	}
	inv, err := lockfile.Load(f.before)
	if err != nil {
		t.Fatal(err)
	}
	return inv.RootScripts
}

// rootCalls of a run: the host npm calls after the fetch.
func rootCallArgs(f *fakeEnv) [][]string {
	var out [][]string
	for _, c := range f.calls[1:] {
		out = append(out, c.args)
	}
	return out
}

// The dependencies passed: the project's own scripts run, after the policy
// is written, and the report says they ran outside the sandbox.
func TestRootScriptsRunWhenEverythingPassed(t *testing.T) {
	f := newFake()
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"})
	setRootScripts(f, map[string]string{"preinstall": "x", "install": "y", "postinstall": "z", "prepare": "husky"})
	o, out, errOut := f.run(t)
	if o != OK {
		t.Fatalf("outcome %v\n%s\n%s", o, out, errOut)
	}
	want := [][]string{{"run-script", "install"}, {"run-script", "prepare"}}
	if got := rootCallArgs(f); !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("root calls %v, want %v", got, want)
	}
	if !pinned(f, "a") {
		t.Error("the dependency wasn't pinned")
	}
	mustContain(t, out,
		"Every dependency passed. Running your project's own scripts (preinstall, install, postinstall, prepare) on the host, OUTSIDE guardpm's sandbox",
		"running `npm run-script install` (outside the sandbox)",
		"Your project's own scripts (preinstall, install, postinstall, prepare) ran OUTSIDE the sandbox, with your full access, after every dependency passed.",
		"Done.")
	// They run after the dependencies' sandbox, and the report, which says
	// they ran, comes last.
	deps, own, rep := strings.Index(out, "running the install scripts of"), strings.Index(out, "Running your project's own scripts"), strings.Index(out, "guardpm ci report")
	if deps < 0 || own < deps || rep < own {
		t.Errorf("out of order: dependencies at %d, the project's own at %d, the report at %d:\n%s", deps, own, rep, out)
	}
}

// The M24 review focus, skipped on failure: whatever stopped the
// dependencies, the project's own scripts don't run.
func TestRootScriptsSkippedWhenADependencyDidntPass(t *testing.T) {
	for _, tt := range []struct {
		name  string
		setup func(f *fakeEnv)
	}{
		{"a script failed", func(f *fakeEnv) { f.shimLog = failing([]string{"a"}, nil, nil) }},
		{"a refused connection", func(f *fakeEnv) { f.denied("node_modules/a", "evil.test") }},
		{"a hard block", func(f *fakeEnv) {
			f.watch.touches = []decoy.Touch{{Owner: "node_modules/a", Rel: ".aws/credentials", Tier: decoy.HardBlock}}
		}},
		{"npm failed", func(f *fakeEnv) { f.outerResult = sandbox.Result{ExitCode: 1} }},
		{"routing mismatch", func(f *fakeEnv) { f.shimLog = failing(nil, nil, []string{"a"}) }},
		{"--frozen-policy with a change", func(f *fakeEnv) { f.frozen = true }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newFake()
			f.project(nil, pkgSpec{name: "a", version: "1.0.0"})
			setRootScripts(f, map[string]string{"postinstall": "z"})
			tt.setup(f)
			o, out, errOut := f.run(t)
			if o == OK {
				t.Fatalf("outcome OK\n%s\n%s", out, errOut)
			}
			if got := rootCallArgs(f); len(got) != 0 {
				t.Errorf("the project's scripts ran: %v", got)
			}
			mustContain(t, out, "Your project's own scripts (postinstall) were NOT run: they run only once every dependency has passed")
		})
	}
}

// A project script that fails: the install is incomplete and the rest
// doesn't run; the dependencies' pins stand.
func TestRootScriptFailureStopsTheRest(t *testing.T) {
	f := newFake()
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"})
	setRootScripts(f, map[string]string{"preinstall": "x", "postinstall": "z", "prepare": "husky"})
	f.rootExit = map[string]int{"postinstall": 3}
	o, out, errOut := f.run(t)
	if o != Incomplete {
		t.Fatalf("outcome %v\n%s\n%s", o, out, errOut)
	}
	want := [][]string{{"run-script", "preinstall"}, {"run-script", "postinstall"}}
	if got := rootCallArgs(f); !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("root calls %v, want %v", got, want)
	}
	mustContain(t, out,
		"Result: INCOMPLETE (exit 1). Your project's own postinstall script failed.",
		"Your project's own scripts (preinstall, postinstall, prepare) ran OUTSIDE the sandbox; postinstall failed (see its output above), so prepare didn't run.")
	if !pinned(f, "a") {
		t.Error("the dependency's pin was lost")
	}
	if strings.Contains(out, "Done.") {
		t.Errorf("said Done:\n%s", out)
	}
}

// No dependency has scripts: the project's own still run.
func TestRootScriptsWithNothingElseToRun(t *testing.T) {
	f := newFake()
	f.lock(map[string]any{"name": "app", "scripts": map[string]string{"prepare": "husky"}},
		map[string]map[string]any{"node_modules/plain": {"version": "1.0.0"}},
		map[string]map[string]any{"node_modules/plain": {"name": "plain", "version": "1.0.0"}})
	o, out, errOut := f.run(t)
	if o != OK || len(f.outers) != 0 {
		t.Fatalf("outcome %v, outer started %d times\n%s\n%s", o, len(f.outers), out, errOut)
	}
	if got := rootCallArgs(f); !slices.EqualFunc(got, [][]string{{"run-script", "prepare"}}, slices.Equal) {
		t.Errorf("root calls %v", got)
	}
}

// setRootScripts gives the fake project's package.json these scripts.
func setRootScripts(f *fakeEnv, scripts map[string]string) {
	for _, m := range []fstest.MapFS{f.before, f.after} {
		var root map[string]any
		if err := json.Unmarshal(m["package.json"].Data, &root); err != nil {
			panic(err)
		}
		root["scripts"] = scripts
		data, _ := json.Marshal(root)
		m["package.json"] = &fstest.MapFile{Data: data}
	}
}
