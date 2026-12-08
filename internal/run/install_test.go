package run

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

// M26: `guardpm install <spec>…`.

// Only specs guardpm handles reach npm (spec D14), and nothing that npm
// could read as an option (the M26 review focus).
func TestCheckSpec(t *testing.T) {
	for _, ok := range []string{
		"left-pad", "left-pad@1.3.0", "left-pad@^1.3", "left-pad@latest", "left-pad@>=1 <2",
		"@scope/pkg", "@scope/pkg@2.0.0", "@scope/pkg@next", "My.Old_Pkg",
		"alias@npm:left-pad@1.3.0", "alias@npm:@scope/pkg",
		"./vendor/pkg-1.0.0.tgz", "../pkg.tar.gz", "/abs/pkg-1.0.0.tgz", "file:../pkg-1.0.0.tgz", "pkg@file:../pkg.tgz",
	} {
		if err := CheckSpec(ok); err != nil {
			t.Errorf("CheckSpec(%q) = %v, want it accepted", ok, err)
		}
	}
	for _, tt := range []struct{ spec, why string }{
		{"--foreground-scripts", "looks like an option"},
		{"--ignore-scripts=false", "looks like an option"},
		{"-g", "looks like an option"},
		{"", "empty"},
		{"git+https://github.com/x/y.git", "a git dependency"},
		{"git+ssh://git@github.com/x/y.git", "a git dependency"},
		{"github:x/y", "a git dependency"},
		{"x/y", "a GitHub repository"},
		{"x/y#main", "a GitHub repository"},
		{"pkg@x/y", "a GitHub repository"},
		{"pkg@github:x/y", "a git dependency"},
		{"pkg@git+https://example.com/r.git", "a git dependency"},
		{"https://example.com/pkg-1.0.0.tgz", "a remote URL"},
		{"pkg@https://example.com/pkg.tgz", "a remote URL"},
		{"ftp://example.com/x", "a URL"},
		{"./vendor/pkg", "a local folder"},
		{"file:../pkg", "a local folder"},
		{"pkg@file:../pkg", "a local folder"},
		{"link:../pkg", "a link to a local folder"},
		{"alias@npm:x/y", "a GitHub repository"},
		{"bad name", "isn't a package name"},
		{"pkg\n--ignore-scripts=false", "isn't a package name"},
	} {
		err := CheckSpec(tt.spec)
		if err == nil || !strings.Contains(err.Error(), tt.why) {
			t.Errorf("CheckSpec(%q) = %v, want %q", tt.spec, err, tt.why)
		}
	}
}

// install: npm adds the packages with no script running, then the same
// pipeline as ci, and the report says install.
func TestInstallAddsThenRunsThePipeline(t *testing.T) {
	f := newFake()
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"})
	f.install = []string{"a@1.0.0", "@scope/b@^2"}
	o, out, errOut := f.run(t)
	if o != OK {
		t.Fatalf("outcome %v\n%s\n%s", o, out, errOut)
	}
	want := []string{"install", "--ignore-scripts", "--", "a@1.0.0", "@scope/b@^2"}
	if len(f.calls) == 0 || !slices.Equal(f.calls[0].args, want) {
		t.Fatalf("npm %v, want %v", f.calls[0].args, want)
	}
	if len(f.outers) != 1 || !pinned(f, "a") {
		t.Errorf("the pipeline didn't run on: %d outer sandboxes, pinned %v", len(f.outers), pinned(f, "a"))
	}
	mustContain(t, out,
		"guardpm install: adding a@1.0.0, @scope/b@^2 with `npm install --ignore-scripts -- a@1.0.0 @scope/b@^2` (no package code runs)",
		"guardpm install report", "a@1.0.0 new none passed → pinned", "Done.")
}

// npm adds what guardpm then refuses (a transitive git dependency, say):
// the run stops, and says how to take it out again.
func TestInstallSaysHowToUndoARefusedAddition(t *testing.T) {
	f := newFake()
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"})
	var lock map[string]any
	if err := json.Unmarshal(f.after["package-lock.json"].Data, &lock); err != nil {
		t.Fatal(err)
	}
	lock["packages"].(map[string]any)["node_modules/fromgit"] = map[string]any{
		"version": "1.0.0", "resolved": "git+ssh://git@github.com/x/fromgit.git#abc",
	}
	data, _ := json.Marshal(lock)
	f.after["package-lock.json"] = &fstest.MapFile{Data: data}
	f.install = []string{"a"}
	o, _, errOut := f.run(t)
	if o != EnvError || len(f.outers) != 0 {
		t.Fatalf("outcome %v, outer started %d times\n%s", o, len(f.outers), errOut)
	}
	mustContain(t, errOut, "guardpm install: after adding a:", "comes from git",
		"npm has already added it to package.json and the lockfile (no package code ran); `npm uninstall --ignore-scripts <name>` takes it out again.")
}
