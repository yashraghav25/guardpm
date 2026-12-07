package run

import (
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/internal/lockfile"
	"github.com/yashraghav25/guardpm/internal/runlog"
)

// The M14 review focus: could the completeness check pass by accident?

func checkInventory() lockfile.Inventory {
	return lockfile.Inventory{Packages: []lockfile.Package{
		{Path: "node_modules/plain", Name: "plain", Version: "1.0.0"},
		{Path: "node_modules/esbuild", Name: "esbuild", Version: "0.25.0", Scripted: true, Events: []string{"preinstall", "postinstall"}},
		{Path: "node_modules/addon", Name: "addon", Version: "1.0.0", Scripted: true, Reason: "binding.gyp", Events: []string{"install (node-gyp rebuild)"}},
		{Path: "node_modules/core-js", Name: "core-js", Version: "3.0.0", Scripted: true, DeniedByNPM: true, Events: []string{"postinstall"}},
		// An optional package npm didn't install (another OS): nothing to run.
		{Path: "node_modules/fsevents", Name: "fsevents", Version: "1.2.13", Scripted: true, Optional: true, Stale: true},
	}}
}

func ran(path, event string) runlog.Entry {
	return runlog.Entry{Path: path, Event: event, Action: runlog.Ran}
}

// allRan is the log of a run where everything went through the shim.
func allRan() []runlog.Entry {
	return []runlog.Entry{
		ran("node_modules/esbuild", "preinstall"),
		ran("node_modules/addon", "install"),
		ran("node_modules/esbuild", "postinstall"),
		{Path: "node_modules/core-js", Event: "postinstall", Action: runlog.DeniedByNPM},
		{Path: "", Event: "postinstall", Action: runlog.DeferredRoot},
	}
}

func TestCheckRoutingPasses(t *testing.T) {
	r := checkRouting(checkInventory(), allRan())
	if len(r.Problems) != 0 {
		t.Fatalf("problems: %v", r.Problems)
	}
	if r.Packages != 2 || r.Ran != 3 || r.Denied != 1 || r.Deferred != 1 {
		t.Errorf("counts = %+v", r)
	}
}

func TestCheckRoutingFindsMismatches(t *testing.T) {
	without := func(drop int) []runlog.Entry {
		e := allRan()
		return append(e[:drop], e[drop+1:]...)
	}
	with := func(extra ...runlog.Entry) []runlog.Entry { return append(allRan(), extra...) }
	tests := []struct {
		name    string
		inv     func(*lockfile.Inventory)
		entries []runlog.Entry
		want    string
	}{
		{"an empty log", nil, nil, "esbuild@0.25.0 (node_modules/esbuild): its preinstall script never reached"},
		{"one event missing", nil, without(2), "its postinstall script never reached"},
		{"the implicit node-gyp step missing", nil, without(1), "addon@1.0.0 (node_modules/addon): its install script never reached"},
		{"a package the lockfile flags but whose package.json shows no scripts",
			func(inv *lockfile.Inventory) {
				inv.Packages = append(inv.Packages, lockfile.Package{Path: "node_modules/sneaky", Name: "sneaky", Version: "1.0.0", Scripted: true, Reason: "lockfile"})
			}, allRan(), "sneaky@1.0.0 (node_modules/sneaky): the lockfile says it has install scripts, but none reached"},
		{"a stale package that isn't optional is still expected",
			func(inv *lockfile.Inventory) {
				inv.Packages = append(inv.Packages, lockfile.Package{Path: "node_modules/gone", Name: "gone", Version: "1.0.0", Scripted: true, Stale: true})
			}, allRan(), "gone@1.0.0 (node_modules/gone): the lockfile says it has install scripts, but none reached"},
		{"nothing expected at all",
			func(inv *lockfile.Inventory) { inv.Packages = inv.Packages[:1] }, nil, "no package was expected to run"},
		{"nothing expected, only denied and deferred calls",
			func(inv *lockfile.Inventory) {
				inv.Packages = []lockfile.Package{{Path: "node_modules/core-js", Name: "core-js", Version: "3.0.0", Scripted: true, DeniedByNPM: true}}
			},
			[]runlog.Entry{{Path: "node_modules/core-js", Event: "postinstall", Action: runlog.DeniedByNPM}, {Path: "", Event: "install", Action: runlog.DeferredRoot}},
			"no package was expected to run"},
		{"an entry for a package without scripts", nil, with(ran("node_modules/plain", "install")), "node_modules/plain, which isn't a package with install scripts"},
		{"an entry for an unknown folder", nil, with(ran("node_modules/ghost", "install")), "node_modules/ghost, which isn't a package"},
		{"an entry outside the project", nil, with(ran("/home/dev/other", "install")), "/home/dev/other, which isn't a package"},
		{"a refusal", nil, with(runlog.Entry{Path: "node_modules/esbuild", Event: "install", Action: runlog.Refused, Reason: "npm says npm_package_name=\"x\""}), `the shim refused a install script in node_modules/esbuild: npm says npm_package_name="x"`},
		{"the project's own script ran", nil, with(ran("", "prepare")), "for your project's own prepare script; it must be deferred"},
		{"a denied package ran", nil, with(ran("node_modules/core-js", "postinstall")), "core-js@3.0.0 (node_modules/core-js): its postinstall script ran, but allowScripts denies it"},
		{"an allowed package skipped as denied", nil,
			append(without(0), runlog.Entry{Path: "node_modules/esbuild", Event: "preinstall", Action: runlog.DeniedByNPM}),
			"skipped its preinstall script as denied by allowScripts, but it isn't"},
		{"an entry for the stale optional package that did run", nil, with(ran("node_modules/fsevents", "install")), ""},
		{"a deferral recorded for a package", nil, with(runlog.Entry{Path: "node_modules/esbuild", Event: "install", Action: runlog.DeferredRoot}), `recorded "deferred-root" for its install script`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inv := checkInventory()
			if tt.inv != nil {
				tt.inv(&inv)
			}
			r := checkRouting(inv, tt.entries)
			if tt.want == "" {
				if len(r.Problems) != 0 {
					t.Errorf("problems: %v", r.Problems)
				}
				return
			}
			if !strings.Contains(strings.Join(r.Problems, "\n"), tt.want) {
				t.Errorf("problems don't mention %q:\n%s", tt.want, strings.Join(r.Problems, "\n"))
			}
		})
	}
}

// One event of a package doesn't vouch for the package's other events, and
// one package's entries don't vouch for another with the same name.
func TestCheckRoutingMatchesByPathAndEvent(t *testing.T) {
	inv := lockfile.Inventory{Packages: []lockfile.Package{
		{Path: "node_modules/esbuild", Name: "esbuild", Version: "0.25.0", Scripted: true, Events: []string{"postinstall"}},
		{Path: "node_modules/vite/node_modules/esbuild", Name: "esbuild", Version: "0.18.0", Scripted: true, Events: []string{"postinstall"}},
	}}
	r := checkRouting(inv, []runlog.Entry{ran("node_modules/esbuild", "postinstall"), ran("node_modules/esbuild", "preinstall")})
	if len(r.Problems) != 1 || !strings.Contains(r.Problems[0], "esbuild@0.18.0 (node_modules/vite/node_modules/esbuild)") {
		t.Errorf("problems: %v", r.Problems)
	}
}
