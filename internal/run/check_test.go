package run

import (
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/internal/decide"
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

// perfectLog is the log of a run where everything went through the shim.
func perfectLog() []runlog.Entry {
	return []runlog.Entry{
		ran("node_modules/esbuild", "preinstall"),
		ran("node_modules/addon", "install"),
		ran("node_modules/esbuild", "postinstall"),
		{Path: "node_modules/core-js", Event: "postinstall", Action: runlog.DeniedByNPM},
		{Path: "", Event: "postinstall", Action: runlog.DeferredRoot},
	}
}

func TestCheckRoutingPasses(t *testing.T) {
	r := checkRouting(checkInventory(), perfectLog())
	if len(r.Problems) != 0 {
		t.Fatalf("problems: %v", r.Problems)
	}
	if r.Packages != 2 || r.Ran != 3 || r.Denied != 1 || r.Deferred != 1 {
		t.Errorf("counts = %+v", r)
	}
}

func TestCheckRoutingFindsMismatches(t *testing.T) {
	without := func(drop int) []runlog.Entry {
		e := perfectLog()
		return append(e[:drop], e[drop+1:]...)
	}
	with := func(extra ...runlog.Entry) []runlog.Entry { return append(perfectLog(), extra...) }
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
			}, perfectLog(), "sneaky@1.0.0 (node_modules/sneaky): the lockfile says it has install scripts, but none reached"},
		{"a stale package that isn't optional is still expected",
			func(inv *lockfile.Inventory) {
				inv.Packages = append(inv.Packages, lockfile.Package{Path: "node_modules/gone", Name: "gone", Version: "1.0.0", Scripted: true, Stale: true})
			}, perfectLog(), "gone@1.0.0 (node_modules/gone): the lockfile says it has install scripts, but none reached"},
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

func TestCheckRoutingOptionalFailures(t *testing.T) {
	inv := lockfile.Inventory{Packages: []lockfile.Package{
		{Path: "node_modules/opt", Name: "opt", Version: "1.0.0", Scripted: true, Optional: true, Events: []string{"install", "postinstall"}},
		{Path: "node_modules/req", Name: "req", Version: "1.0.0", Scripted: true, Events: []string{"postinstall"}},
	}}
	optFailed := func(path, event string) runlog.Entry {
		return runlog.Entry{Path: path, Event: event, Action: runlog.OptionalFailed, ExitCode: 1}
	}
	// The optional package failed at install, and its postinstall was
	// skipped: both went through the shim.
	r := checkRouting(inv, []runlog.Entry{optFailed("node_modules/opt", "install"), optFailed("node_modules/opt", "postinstall"), ran("node_modules/req", "postinstall")})
	if len(r.Problems) != 0 || r.OptionalFailed != 2 || r.Ran != 1 {
		t.Errorf("routing = %+v", r)
	}
	// Only an optional package can fail that way.
	r = checkRouting(inv, []runlog.Entry{ran("node_modules/opt", "install"), ran("node_modules/opt", "postinstall"), optFailed("node_modules/req", "postinstall")})
	if !strings.Contains(strings.Join(r.Problems, "\n"), "req@1.0.0 (node_modules/req): the shim recorded its postinstall script as an optional failure, but it isn't optional") {
		t.Errorf("problems: %v", r.Problems)
	}
}

// The M15 outcomes: what each package's log entries mean for the policy.
func TestOutcomes(t *testing.T) {
	inv := lockfile.Inventory{Packages: []lockfile.Package{
		{Path: "node_modules/ok", Name: "ok", Version: "1", Scripted: true, Events: []string{"preinstall", "postinstall"}},
		{Path: "node_modules/half", Name: "half", Version: "1", Scripted: true, Events: []string{"preinstall", "postinstall"}},
		{Path: "node_modules/fails", Name: "fails", Version: "1", Scripted: true, Events: []string{"postinstall"}},
		{Path: "node_modules/slow", Name: "slow", Version: "1", Scripted: true, Events: []string{"postinstall"}},
		{Path: "node_modules/opt", Name: "opt", Version: "1", Scripted: true, Optional: true, Events: []string{"install"}},
		{Path: "node_modules/never", Name: "never", Version: "1", Scripted: true, Events: []string{"install"}},
		{Path: "node_modules/lockonly", Name: "lockonly", Version: "1", Scripted: true},
		{Path: "node_modules/denied", Name: "denied", Version: "1", Scripted: true, DeniedByNPM: true, Events: []string{"install"}},
		{Path: "node_modules/elsewhere", Name: "elsewhere", Version: "1", Scripted: true, Optional: true, Stale: true},
		{Path: "node_modules/refused", Name: "refused", Version: "1", Scripted: true, Events: []string{"install"}},
	}}
	entries := []runlog.Entry{
		ran("node_modules/ok", "preinstall"), ran("node_modules/ok", "postinstall"),
		ran("node_modules/half", "preinstall"), // npm stopped before its postinstall
		{Path: "node_modules/fails", Event: "postinstall", Action: runlog.Ran, ExitCode: 1},
		{Path: "node_modules/slow", Event: "postinstall", Action: runlog.Ran, ExitCode: 124, TimedOut: true},
		{Path: "node_modules/opt", Event: "install", Action: runlog.OptionalFailed, ExitCode: 1},
		ran("node_modules/lockonly", "install"),
		{Path: "node_modules/denied", Event: "install", Action: runlog.DeniedByNPM},
		{Path: "node_modules/refused", Event: "install", Action: runlog.Refused, Reason: "forged"},
	}
	got, remove := outcomes(inv, entries, nil, nil)
	want := map[string]decide.Outcome{
		"node_modules/ok":       decide.Succeeded,
		"node_modules/half":     decide.NotRun,
		"node_modules/fails":    decide.Failed,
		"node_modules/slow":     decide.Failed,
		"node_modules/opt":      decide.Failed,
		"node_modules/never":    decide.NotRun,
		"node_modules/lockonly": decide.Succeeded,
		"node_modules/refused":  decide.Failed,
	}
	for path, w := range want {
		if got[path] != w {
			t.Errorf("%s: %v, want %v", path, got[path], w)
		}
	}
	for _, path := range []string{"node_modules/denied", "node_modules/elsewhere"} {
		if o, ok := got[path]; ok {
			t.Errorf("%s isn't expected to run, but has outcome %v", path, o)
		}
	}
	if len(remove) != 1 || remove[0].Path != "node_modules/opt" {
		t.Errorf("remove = %+v, want only the optional package that failed", remove)
	}
}

// A failure stays a failure: a later success of another event, or an
// optional-failed entry claimed for a package that isn't optional, never
// turns it into something removable or pinnable.
func TestOutcomesNeverSoftenFailures(t *testing.T) {
	inv := lockfile.Inventory{Packages: []lockfile.Package{
		{Path: "node_modules/a", Name: "a", Version: "1", Scripted: true, Events: []string{"preinstall", "postinstall"}},
	}}
	got, remove := outcomes(inv, []runlog.Entry{
		{Path: "node_modules/a", Event: "preinstall", Action: runlog.Ran, ExitCode: 3},
		ran("node_modules/a", "postinstall"),
		{Path: "node_modules/a", Event: "postinstall", Action: runlog.OptionalFailed, ExitCode: 1},
	}, nil, nil)
	if got["node_modules/a"] != decide.Failed || len(remove) != 0 {
		t.Errorf("outcome %v, remove %v", got["node_modules/a"], remove)
	}
}

// M22: a decoy credential read is a violation, whatever the log says: the
// script may have been killed before the shim logged anything, or exited 0
// before the kill. Being optional never softens it.
func TestOutcomesDecoyReadIsAViolation(t *testing.T) {
	inv := lockfile.Inventory{Packages: []lockfile.Package{
		{Path: "node_modules/killed", Name: "killed", Version: "1", Scripted: true, Events: []string{"postinstall"}},
		{Path: "node_modules/quick", Name: "quick", Version: "1", Scripted: true, Events: []string{"postinstall"}},
		{Path: "node_modules/opt", Name: "opt", Version: "1", Scripted: true, Optional: true, Events: []string{"postinstall"}},
		{Path: "node_modules/clean", Name: "clean", Version: "1", Scripted: true, Events: []string{"postinstall"}},
	}}
	read := map[string][]string{
		"node_modules/killed": {"~/.aws/credentials"},
		"node_modules/quick":  {"~/.ssh/id_rsa"},
		"node_modules/opt":    {"~/.git-credentials"},
	}
	got, remove := outcomes(inv, []runlog.Entry{
		ran("node_modules/quick", "postinstall"),
		{Path: "node_modules/opt", Event: "postinstall", Action: runlog.OptionalFailed, ExitCode: 1},
		ran("node_modules/clean", "postinstall"),
	}, nil, read)
	for _, p := range []string{"node_modules/killed", "node_modules/quick", "node_modules/opt"} {
		if got[p] != decide.Failed {
			t.Errorf("%s: %v, want Failed (it read a decoy credential)", p, got[p])
		}
	}
	if got["node_modules/clean"] != decide.Succeeded {
		t.Errorf("clean: %v", got["node_modules/clean"])
	}
	if len(remove) != 0 {
		t.Errorf("remove = %+v: an optional package that read credentials must fail the install, not be removed", remove)
	}
}
