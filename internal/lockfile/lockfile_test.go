package lockfile

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

// project builds an in-memory project: a root package.json, a lockfile with
// the given entries, and optionally installed files.
type project struct {
	root    map[string]any
	version int
	entries map[string]map[string]any
	files   map[string]string // extra files, e.g. installed package.json
}

func newProject() *project {
	return &project{
		root:    map[string]any{"name": "app", "version": "1.0.0"},
		version: 3,
		entries: map[string]map[string]any{},
		files:   map[string]string{},
	}
}

func (p *project) dep(path, version string, extra map[string]any) *project {
	e := map[string]any{"version": version, "integrity": "sha512-" + path, "resolved": "https://registry.npmjs.org/x/-/x-" + version + ".tgz"}
	for k, v := range extra {
		e[k] = v
	}
	p.entries[path] = e
	return p
}

// installed writes node_modules/<path>/package.json (and binding.gyp).
func (p *project) installed(path, version string, scripts map[string]string, gyp bool) *project {
	m, _ := json.Marshal(map[string]any{"name": nameFromPath(path), "version": version, "scripts": scripts})
	p.files[path+"/package.json"] = string(m)
	if gyp {
		p.files[path+"/binding.gyp"] = "{}"
	}
	return p
}

func (p *project) fs() fstest.MapFS {
	root, _ := json.Marshal(p.root)
	pkgs := map[string]any{"": map[string]any{"name": "app", "version": "1.0.0"}}
	for k, v := range p.entries {
		pkgs[k] = v
	}
	lock, _ := json.Marshal(map[string]any{"name": "app", "lockfileVersion": p.version, "packages": pkgs})
	m := fstest.MapFS{
		"package.json":      {Data: root},
		"package-lock.json": {Data: lock},
	}
	for k, v := range p.files {
		m[k] = &fstest.MapFile{Data: []byte(v)}
	}
	return m
}

func load(t *testing.T, p *project) Inventory {
	t.Helper()
	inv, err := Load(p.fs())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return inv
}

func find(t *testing.T, inv Inventory, path string) Package {
	t.Helper()
	for _, p := range inv.Packages {
		if p.Path == path {
			return p
		}
	}
	t.Fatalf("no package at %s", path)
	return Package{}
}

func scope(t *testing.T, p *project) []string {
	t.Helper()
	_, err := Load(p.fs())
	var se *ScopeError
	if !errors.As(err, &se) {
		t.Fatalf("Load error = %v, want a ScopeError", err)
	}
	return se.Problems
}

func mustMention(t *testing.T, problems []string, subs ...string) {
	t.Helper()
	joined := strings.Join(problems, "\n")
	for _, s := range subs {
		if !strings.Contains(joined, s) {
			t.Errorf("problems don't mention %q:\n%s", s, joined)
		}
	}
}

// ---- reading the lockfile ------------------------------------------------------------

func TestInventoryFromLockfileFlags(t *testing.T) {
	p := newProject().
		dep("node_modules/plain", "1.0.0", nil).
		dep("node_modules/esbuild", "0.25.0", map[string]any{"hasInstallScript": true}).
		dep("node_modules/@scope/native", "2.0.0", map[string]any{"hasInstallScript": true}).
		dep("node_modules/fsevents", "2.3.3", map[string]any{"hasInstallScript": true, "optional": true}).
		dep("node_modules/a/node_modules/esbuild", "0.18.0", map[string]any{"hasInstallScript": true}).
		dep("node_modules/aliased", "1.0.0", map[string]any{"name": "real-name"})
	inv := load(t, p)

	if inv.LockfileName != "package-lock.json" || inv.LockfileVersion != 3 || inv.Installed {
		t.Errorf("inventory header = %+v", inv)
	}
	if len(inv.Packages) != 6 {
		t.Fatalf("%d packages, want 6", len(inv.Packages))
	}
	var paths []string
	for _, s := range inv.Scripted() {
		paths = append(paths, s.Path)
	}
	want := []string{"node_modules/@scope/native", "node_modules/a/node_modules/esbuild", "node_modules/esbuild", "node_modules/fsevents"}
	if !slices.Equal(paths, want) {
		t.Errorf("scripted = %v, want %v (sorted by path)", paths, want)
	}
	if got := find(t, inv, "node_modules/@scope/native"); got.Name != "@scope/native" || got.Reason != "lockfile" {
		t.Errorf("scoped package = %+v", got)
	}
	if got := find(t, inv, "node_modules/a/node_modules/esbuild"); got.Name != "esbuild" || got.Version != "0.18.0" {
		t.Errorf("nested duplicate = %+v", got)
	}
	if got := find(t, inv, "node_modules/fsevents"); !got.Optional {
		t.Error("optional flag lost")
	}
	if got := find(t, inv, "node_modules/aliased"); got.Name != "real-name" {
		t.Errorf("aliased package name = %q, want the lockfile's name", got.Name)
	}
	if got := find(t, inv, "node_modules/esbuild"); got.Integrity == "" {
		t.Error("integrity not kept (spec D5 pins on it)")
	}
}

func TestLockfileVersion2AndShrinkwrap(t *testing.T) {
	p := newProject().dep("node_modules/x", "1.0.0", map[string]any{"hasInstallScript": true})
	p.version = 2
	if inv := load(t, p); inv.LockfileVersion != 2 || len(inv.Scripted()) != 1 {
		t.Errorf("v2: %+v", inv)
	}

	fsys := p.fs()
	fsys["npm-shrinkwrap.json"] = fsys["package-lock.json"]
	delete(fsys, "package-lock.json")
	inv, err := Load(fsys)
	if err != nil || inv.LockfileName != "npm-shrinkwrap.json" {
		t.Errorf("shrinkwrap: %v %+v; npm prefers npm-shrinkwrap.json", err, inv)
	}
}

func TestRootScripts(t *testing.T) {
	p := newProject()
	p.root["scripts"] = map[string]string{"prepare": "husky", "test": "jest", "preinstall": "x", "postinstall": "y"}
	if got := load(t, p).RootScripts; !slices.Equal(got, []string{"preinstall", "postinstall", "prepare"}) {
		t.Errorf("root scripts = %v, want npm ci order without non-lifecycle scripts", got)
	}

	p = newProject()
	p.files["binding.gyp"] = "{}"
	if got := load(t, p).RootScripts; !slices.Equal(got, []string{"install (node-gyp rebuild)"}) {
		t.Errorf("root with binding.gyp = %v", got)
	}

	// The implicit build comes first, before prepublish and prepare too
	// (M24: it used to be put last when there was no postinstall).
	p = newProject()
	p.files["binding.gyp"] = "{}"
	p.root["scripts"] = map[string]string{"prepare": "husky", "prepublish": "x"}
	if got := load(t, p).RootScripts; !slices.Equal(got, []string{ImplicitInstall, "prepublish", "prepare"}) {
		t.Errorf("root with binding.gyp and prepare = %v", got)
	}
}

// ---- the binding.gyp rule (spec D4, M1 finding) -------------------------------------

func TestBindingGypRule(t *testing.T) {
	tests := []struct {
		name         string
		flag         bool // lockfile hasInstallScript, as npm writes it
		scripts      map[string]string
		gyp          bool
		wantScripted bool
		wantReason   string
		wantEvents   []string
	}{
		{"binding.gyp only: npm runs node-gyp, lockfile says false", false, nil, true,
			true, "binding.gyp", []string{"install (node-gyp rebuild)"}},
		{"binding.gyp + postinstall: implicit install still added", true, map[string]string{"postinstall": "p"}, true,
			true, "lockfile", []string{"install (node-gyp rebuild)", "postinstall"}},
		{"binding.gyp + preinstall + postinstall: a preinstall also disables the implicit step", true, map[string]string{"preinstall": "a", "postinstall": "b"}, true,
			true, "lockfile", []string{"preinstall", "postinstall"}},
		{"binding.gyp + install: no implicit step", true, map[string]string{"install": "make"}, true,
			true, "lockfile", []string{"install"}},
		{"binding.gyp + preinstall only: no implicit step", true, map[string]string{"preinstall": "a"}, true,
			true, "lockfile", []string{"preinstall"}},
		{"no binding.gyp, no scripts", false, nil, false,
			false, "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newProject().
				dep("node_modules/addon", "1.0.0", map[string]any{"hasInstallScript": tt.flag}).
				installed("node_modules/addon", "1.0.0", tt.scripts, tt.gyp)
			p.files["node_modules/.package-lock.json"] = "{}"
			inv := load(t, p)
			if !inv.Installed {
				t.Fatal("Installed = false with node_modules present")
			}
			got := find(t, inv, "node_modules/addon")
			if got.Scripted != tt.wantScripted || got.Reason != tt.wantReason || !slices.Equal(got.Events, tt.wantEvents) {
				t.Errorf("got scripted=%v reason=%q events=%v; want %v %q %v",
					got.Scripted, got.Reason, got.Events, tt.wantScripted, tt.wantReason, tt.wantEvents)
			}
		})
	}
}

func TestBindingGypNeedsInstalledPackages(t *testing.T) {
	// Without node_modules, a binding.gyp-only package can't be detected.
	p := newProject().dep("node_modules/addon", "1.0.0", nil)
	inv := load(t, p)
	if inv.Installed || len(inv.Scripted()) != 0 {
		t.Errorf("inventory = %+v; the lockfile alone can't reveal binding.gyp", inv)
	}
}

func TestStaleInstall(t *testing.T) {
	p := newProject().
		dep("node_modules/a", "2.0.0", map[string]any{"hasInstallScript": true}).
		installed("node_modules/a", "1.0.0", map[string]string{"postinstall": "x"}, false).
		dep("node_modules/missing", "1.0.0", map[string]any{"hasInstallScript": true})
	p.files["node_modules/.package-lock.json"] = "{}"
	inv := load(t, p)
	if inv.StaleCount() != 2 {
		t.Errorf("StaleCount = %d, want 2 (wrong version, and not installed at all)", inv.StaleCount())
	}
	if a := find(t, inv, "node_modules/a"); !a.Scripted || a.Events != nil {
		t.Errorf("stale package should keep the lockfile flag and have no events from the wrong version: %+v", a)
	}
}

// ---- allowScripts (spec D16) --------------------------------------------------------

func TestAllowScriptsDenials(t *testing.T) {
	p := newProject().
		dep("node_modules/denied", "1.0.0", map[string]any{"hasInstallScript": true}).
		dep("node_modules/denied-pinned", "1.0.0", map[string]any{"hasInstallScript": true}).
		dep("node_modules/@scope/denied", "3.0.0", map[string]any{"hasInstallScript": true}).
		dep("node_modules/allowed", "1.0.0", map[string]any{"hasInstallScript": true}).
		dep("node_modules/a/node_modules/denied", "0.9.0", map[string]any{"hasInstallScript": true}).
		dep("node_modules/no-scripts", "1.0.0", nil)
	p.root["allowScripts"] = map[string]any{
		"denied":              false,
		"denied-pinned@2.0.0": false, // a different version: denied by name anyway
		"@scope/denied@^3":    false,
		"allowed":             true,
		"allowed@1.0.0":       "something npm may add later",
		"no-scripts":          false,
	}
	inv := load(t, p)
	want := map[string]bool{
		"node_modules/denied": true, "node_modules/denied-pinned": true, "node_modules/@scope/denied": true,
		"node_modules/a/node_modules/denied": true, "node_modules/allowed": false, "node_modules/no-scripts": false,
	}
	for path, w := range want {
		if got := find(t, inv, path).DeniedByNPM; got != w {
			t.Errorf("%s: DeniedByNPM = %v, want %v", path, got, w)
		}
	}
}

func TestSpecName(t *testing.T) {
	for in, want := range map[string]string{
		"a": "a", "a@1.2.3": "a", "a@1 || 2": "a", "@s/a": "@s/a", "@s/a@^1": "@s/a",
	} {
		if got := specName(in); got != want {
			t.Errorf("specName(%q) = %q, want %q", in, got, want)
		}
	}
}

// ---- refusals (spec D14) ------------------------------------------------------------

func TestRefusals(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*project) fstest.MapFS
		want  []string
	}{
		{"no lockfile", func(p *project) fstest.MapFS {
			f := p.fs()
			delete(f, "package-lock.json")
			return f
		}, []string{"no package-lock.json", "--package-lock-only --ignore-scripts"}},
		{"no package.json", func(p *project) fstest.MapFS {
			f := p.fs()
			delete(f, "package.json")
			return f
		}, []string{"no package.json"}},
		{"lockfile v1", func(p *project) fstest.MapFS {
			f := p.fs()
			f["package-lock.json"] = &fstest.MapFile{Data: []byte(`{"lockfileVersion":1,"dependencies":{}}`)}
			return f
		}, []string{"lockfile version 1", "version 2 or newer"}},
		{"lockfile v4", func(p *project) fstest.MapFS { p.version = 4; return p.fs() }, []string{"version 4, newer"}},
		{"broken lockfile JSON", func(p *project) fstest.MapFS {
			f := p.fs()
			f["package-lock.json"] = &fstest.MapFile{Data: []byte(`{`)}
			return f
		}, []string{"isn't valid JSON"}},
		{"workspaces in package.json", func(p *project) fstest.MapFS {
			p.root["workspaces"] = []string{"packages/*"}
			return p.fs()
		}, []string{"workspaces"}},
		{"file: folder link", func(p *project) fstest.MapFS {
			p.entries["node_modules/local"] = map[string]any{"resolved": "local", "link": true}
			p.entries["local"] = map[string]any{"version": "1.0.0"}
			return p.fs()
		}, []string{"node_modules/local is a link", `"local"`}},
		{"git dependency in the lockfile", func(p *project) fstest.MapFS {
			p.dep("node_modules/is-number", "7.0.0", map[string]any{"resolved": "git+ssh://git@github.com/x/is-number.git#98e8ff1"})
			return p.fs()
		}, []string{"comes from git", "git+ssh://"}},
		{"git and URL specs in package.json", func(p *project) fstest.MapFS {
			p.root["dependencies"] = map[string]string{
				"a": "github:owner/a", "b": "owner/b#main", "c": "https://example.com/c.tgz",
				"d": "^1.2.3", "e": "file:./vendor/e-1.0.0.tgz", "f": "npm:@s/f@1",
			}
			p.root["devDependencies"] = map[string]string{"g": "link:../g"}
			return p.fs()
		}, []string{"a comes from git", "b comes from git", "c comes from a remote tarball URL", "g is a link:"}},
		{"malformed allowScripts", func(p *project) fstest.MapFS {
			p.root["allowScripts"] = []string{"x"}
			return p.fs()
		}, []string{"allowScripts"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(tt.setup(newProject()))
			var se *ScopeError
			if !errors.As(err, &se) {
				t.Fatalf("err = %v, want a ScopeError", err)
			}
			mustMention(t, se.Problems, tt.want...)
		})
	}
}

func TestRefusalsAreAllReportedTogether(t *testing.T) {
	p := newProject().dep("node_modules/g", "1.0.0", map[string]any{"resolved": "git+https://example.com/g.git#abc"})
	p.root["workspaces"] = []string{"a"}
	p.root["dependencies"] = map[string]string{"u": "https://example.com/u.tgz"}
	if problems := scope(t, p); len(problems) != 3 {
		t.Errorf("got %d problems, want all 3 at once: %v", len(problems), problems)
	}
}

func TestAllowedSources(t *testing.T) {
	p := newProject().
		dep("node_modules/registry", "1.0.0", nil).
		dep("node_modules/private", "1.0.0", map[string]any{"resolved": "https://npm.pkg.github.com/download/@o/private/1.0.0/abc"}).
		dep("node_modules/tarball", "1.0.0", map[string]any{"resolved": "file:../tarballs/tarball-1.0.0.tgz"}).
		dep("node_modules/no-resolved", "1.0.0", map[string]any{"resolved": ""})
	p.root["dependencies"] = map[string]string{"tarball": "file:../tarballs/tarball-1.0.0.tgz", "registry": "^1"}
	if inv := load(t, p); len(inv.Packages) != 4 {
		t.Errorf("registry, private-registry, file: tarball and resolved-less packages must all be accepted: %+v", inv.Packages)
	}
}

func TestDependencyPaths(t *testing.T) {
	inv := Inventory{Packages: []Package{
		{Path: "node_modules/a", Dependencies: []string{"@s/x", "b", "c", "missing"}},
		{Path: "node_modules/a/node_modules/b"},
		{Path: "node_modules/b"},
		{Path: "node_modules/c"},
		{Path: "node_modules/@s/x", Dependencies: []string{"c"}},
		{Path: "node_modules/@s/x/node_modules/d", Dependencies: []string{"b", "c"}},
		{Path: "node_modules/@s/x/node_modules/c"},
	}}
	for i, want := range map[int][]string{
		0: {"node_modules/@s/x", "node_modules/a/node_modules/b", "node_modules/c"},
		4: {"node_modules/@s/x/node_modules/c"},
		5: {"node_modules/b", "node_modules/@s/x/node_modules/c"},
	} {
		if got := inv.DependencyPaths(inv.Packages[i]); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", inv.Packages[i].Path, got, want)
		}
	}
	for name, want := range map[string]bool{
		"a": true, "@s/x": true, "": false, "..": false, "@s/..": false, "../x": false, "a/b": false, "@s/x/y": false, "@s/": false,
	} {
		if validDependency(name) != want {
			t.Errorf("validDependency(%q) = %v", name, !want)
		}
	}
}
