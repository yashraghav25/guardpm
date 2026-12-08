package run

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/internal/decoy"
	"github.com/yashraghav25/guardpm/internal/runplan"
	"github.com/yashraghav25/guardpm/internal/sandbox"
)

// M22: the decoy watcher and the kill switch.

// pinned reports whether the last policy guardpm wrote pins name.
func pinned(f *fakeEnv, name string) bool {
	if len(f.written) == 0 {
		return false
	}
	e := f.written[len(f.written)-1].Packages[name]
	return e != nil && len(e.Pins) > 0
}

// mustContain checks for each sub in s, with runs of white space counting
// as one space: the report wraps its lines, and aligns its table.
func mustContain(t *testing.T, s string, subs ...string) {
	t.Helper()
	flat := strings.Join(strings.Fields(s), " ")
	for _, sub := range subs {
		if !strings.Contains(flat, strings.Join(strings.Fields(sub), " ")) {
			t.Errorf("missing %q in:\n%s", sub, s)
		}
	}
}

// Reading a credential kills the outer sandbox at once: the package's
// script dies before the shim can log it, and it's a violation, never "not
// run"; nothing is pinned for it.
func TestHardBlockKillsTheSandbox(t *testing.T) {
	f := newFake()
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"}, pkgSpec{name: "b", version: "1.0.0"})
	f.shimLog = failing(nil, nil, []string{"a"}) // killed mid-script: no entry
	f.during = func(sandbox.Outer) {
		f.watch.fire(decoy.Touch{Owner: "node_modules/a", Rel: ".aws/credentials", Tier: decoy.HardBlock})
	}
	o, out, errOut := f.run(t)
	if o != Incomplete {
		t.Fatalf("outcome %v, want Incomplete (exit 1)\n%s\n%s", o, out, errOut)
	}
	if !f.stopped {
		t.Error("the alarm didn't stop the outer sandbox")
	}
	mustContain(t, errOut,
		"hard block: a@1.0.0 read the decoy credentials ~/.aws/credentials, so guardpm stopped the whole install at once",
		"`npm rebuild` was killed with everything in its sandbox")
	mustContain(t, out, "a@1.0.0 new none VIOLATION → blocked", "a@1.0.0 (new): VIOLATION. It read the decoy credentials ~/.aws/credentials.", "No permission allows this")
	if pinned(f, "a") {
		t.Error("a was pinned")
	}
}

// The M22 review focus, through the run: npm exited 0 before the watcher's
// alarm (the event is only read by Stop). It still counts.
func TestDecoyReadAfterNpmExitedStillCounts(t *testing.T) {
	f := newFake()
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"}, pkgSpec{name: "b", version: "1.0.0"})
	f.watch.touches = []decoy.Touch{{Owner: "node_modules/a", Rel: ".ssh/id_ed25519", Tier: decoy.HardBlock}}
	o, out, errOut := f.run(t)
	if o != Incomplete {
		t.Fatalf("outcome %v, want Incomplete\n%s\n%s", o, out, errOut)
	}
	mustContain(t, out, "VIOLATION. It read the decoy credentials ~/.ssh/id_ed25519.")
	if pinned(f, "a") {
		t.Error("a was pinned although it read a credential")
	}
	if !pinned(f, "b") {
		t.Error("b, which ran cleanly, wasn't pinned")
	}
}

// The same with the real inotify watcher: the "script" reads its decoy,
// and the "sandbox" ends at once.
func TestRealWatcherCountsAReadRightBeforeTheEnd(t *testing.T) {
	f := newFake()
	f.realWatch = true
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"}, pkgSpec{name: "b", version: "1.0.0"})
	f.during = func(o sandbox.Outer) {
		plan, err := runplan.Read(o.PlanFile)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range plan.Packages {
			if p.Path == "node_modules/a" {
				if _, err := os.ReadFile(filepath.Join(p.Home, ".docker", "config.json")); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	o, out, errOut := f.run(t)
	if o != Incomplete {
		t.Fatalf("outcome %v, want Incomplete\n%s\n%s", o, out, errOut)
	}
	mustContain(t, out, "a@1.0.0 (new): VIOLATION. It read the decoy credentials ~/.docker/config.json.")
	if pinned(f, "a") {
		t.Error("a was pinned")
	}
}

// ~/.npmrc is a warning and a listed folder a note: recorded, never
// blocking, and the packages are pinned as usual.
func TestWarningsAndNotesDontBlock(t *testing.T) {
	f := newFake()
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"}, pkgSpec{name: "b", version: "1.0.0"})
	f.watch.touches = []decoy.Touch{
		{Owner: "node_modules/a", Rel: ".npmrc", Tier: decoy.Warn},
		{Owner: "node_modules/b", Rel: ".aws", Tier: decoy.Listed},
		{Owner: "node_modules/b", Rel: "", Tier: decoy.Listed},
		{Owner: "outer", Rel: "", Tier: decoy.Listed},
	}
	o, out, errOut := f.run(t)
	if o != OK {
		t.Fatalf("outcome %v, want OK\n%s\n%s", o, out, errOut)
	}
	mustContain(t, out,
		"Warnings: - a@1.0.0 read the decoy ~/.npmrc. That's npm's config",
		"Notes: - b@1.0.0 listed the decoy folder ~/.aws, ~ (informational",
		"- npm itself (in the outer sandbox) listed the decoy folder ~ (informational")
	if strings.Contains(errOut, "hard block") || strings.Contains(out, "VIOLATION") {
		t.Errorf("a warning was treated as a block:\n%s\n%s", out, errOut)
	}
	if !pinned(f, "a") || !pinned(f, "b") {
		t.Error("warnings kept a package from being pinned")
	}
}

// Only npm runs in the outer sandbox, and it never reads credentials: a
// read there means a script got around the shim, so nothing of the run is
// trusted and nothing is written.
func TestOuterDecoyReadTrustsNothing(t *testing.T) {
	f := newFake()
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"})
	f.during = func(sandbox.Outer) {
		f.watch.fire(decoy.Touch{Owner: "outer", Rel: ".git-credentials", Tier: decoy.HardBlock})
	}
	o, out, errOut := f.run(t)
	if o != Incomplete || len(f.written) != 0 || !f.stopped {
		t.Fatalf("outcome %v, %d policies written, stopped %v\n%s\n%s", o, len(f.written), f.stopped, out, errOut)
	}
	mustContain(t, out, "Stopped: a hard block in the outer sandbox, where only npm runs: something read the decoy credentials ~/.git-credentials.", "Don't use this node_modules")
}

// Fail closed: a watcher that can't vouch for every read stops the run, and
// nothing is written.
func TestWatcherFailureFailsClosed(t *testing.T) {
	f := newFake()
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"})
	f.watch.err = errors.New("the inotify queue overflowed")
	o, out, errOut := f.run(t)
	if o != Incomplete || len(f.written) != 0 {
		t.Fatalf("outcome %v, %d policies written\n%s\n%s", o, len(f.written), out, errOut)
	}
	mustContain(t, out, "Stopped: guardpm's decoy watcher failed: the inotify queue overflowed.")
}

// No script runs unwatched.
func TestNoWatcherNoScripts(t *testing.T) {
	f := newFake()
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"})
	f.watchErr = errors.New("inotify: too many instances")
	o, _, errOut := f.run(t)
	if o != EnvError || len(f.outers) != 0 {
		t.Fatalf("outcome %v, outer started %d times\n%s", o, len(f.outers), errOut)
	}
	mustContain(t, errOut, "watching the decoy credentials: inotify: too many instances")
}

// Every home is watched: the outer sandbox's and each running package's.
func TestEveryHomeIsWatched(t *testing.T) {
	f := newFake()
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"}, pkgSpec{name: "b", version: "1.0.0"})
	if o, out, errOut := f.run(t); o != OK {
		t.Fatalf("outcome %v\n%s\n%s", o, out, errOut)
	}
	plan := seenPlan(t, f)
	if len(f.watch.homes) != 3 || f.watch.homes["outer"].Dir != f.outers[0].RunDir+"/home" {
		t.Errorf("watched %v", f.watch.homes)
	}
	for _, p := range plan.Packages {
		if f.watch.homes[p.Path].Dir != p.Home {
			t.Errorf("%s: watched %q, but its sandbox mounts %q", p.Path, f.watch.homes[p.Path].Dir, p.Home)
		}
	}
}

// ---- M23: canaries on the wire --------------------------------------------------------

// The proxy scans for every decoy value of the run, from every home, and is
// told so before any socket opens.
func TestProxyScansForEveryCanary(t *testing.T) {
	f := newFake()
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"}, pkgSpec{name: "b", version: "1.0.0"})
	if o, out, errOut := f.run(t); o != OK {
		t.Fatalf("outcome %v\n%s\n%s", o, out, errOut)
	}
	if f.net.scanLate || f.net.alarm == nil {
		t.Fatalf("Scan after Listen (%v), or no alarm", f.net.scanLate)
	}
	var want []string
	for _, h := range f.watch.homes {
		want = append(want, h.Canaries...)
	}
	slices.Sort(want)
	got := slices.Sorted(slices.Values(f.net.canaries))
	if len(want) < 3*10 || !slices.Equal(got, want) {
		t.Errorf("scanning for %d canaries, want all %d of the 3 homes", len(got), len(want))
	}
}

// A decoy token on the wire: the proxy's alarm kills the sandbox, and the
// package is a violation, never pinned.
func TestCanaryOnTheWireKillsTheSandbox(t *testing.T) {
	f := newFake()
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"}, pkgSpec{name: "b", version: "1.0.0"})
	f.shimLog = failing(nil, nil, []string{"a"})
	f.during = func(sandbox.Outer) { f.leak("node_modules/a", "sink.test", "body", true) }
	o, out, errOut := f.run(t)
	if o != Incomplete || !f.stopped {
		t.Fatalf("outcome %v, stopped %v\n%s\n%s", o, f.stopped, out, errOut)
	}
	mustContain(t, errOut, "hard block: a@1.0.0 tried to send a decoy credential to sink.test (in the request body), so guardpm stopped the whole install at once")
	mustContain(t, out, "a@1.0.0 (new): VIOLATION. It tried to send a decoy credential to sink.test (in the request body).")
	if pinned(f, "a") {
		t.Error("a was pinned")
	}
}

// Both kinds of hard block for one package, and one found only in the log
// (npm exited before the alarm): all reported, the install fails.
func TestEveryHardBlockIsReported(t *testing.T) {
	f := newFake()
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"}, pkgSpec{name: "b", version: "1.0.0"})
	f.watch.touches = []decoy.Touch{{Owner: "node_modules/a", Rel: ".npmrc", Tier: decoy.Warn}, {Owner: "node_modules/a", Rel: ".aws/credentials", Tier: decoy.HardBlock}}
	f.leak("node_modules/a", strings.ToLower("npm_xyz")+".example", "hostname", false)
	f.leak("node_modules/b", "allowed.test", "headers", false)
	o, out, errOut := f.run(t)
	if o != Incomplete {
		t.Fatalf("outcome %v\n%s\n%s", o, out, errOut)
	}
	mustContain(t, out,
		"a@1.0.0 (new): VIOLATION. It read the decoy credentials ~/.aws/credentials; it tried to send a decoy credential to npm_xyz.example (as the hostname).",
		"b@1.0.0 (new): VIOLATION. It tried to send a decoy credential to allowed.test (in the request headers).")
	if pinned(f, "a") || pinned(f, "b") {
		t.Error("a package with a hard block was pinned")
	}
}

// The outer sandbox (npm) sending a canary: a script got around the shim,
// so nothing is trusted or written.
func TestOuterCanaryTrustsNothing(t *testing.T) {
	f := newFake()
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"})
	f.during = func(sandbox.Outer) { f.leak("outer", "registry.test", "headers", true) }
	o, out, errOut := f.run(t)
	if o != Incomplete || len(f.written) != 0 {
		t.Fatalf("outcome %v, %d written\n%s\n%s", o, len(f.written), out, errOut)
	}
	mustContain(t, out, "something tried to send a decoy credential to registry.test (in the request headers).")
}

func TestProxyScanFailureStopsTheRun(t *testing.T) {
	f := newFake()
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"})
	f.net.scanErr = errors.New("proxy: canary too short")
	if o, _, errOut := f.run(t); o != EnvError || len(f.outers) != 0 {
		t.Fatalf("outcome %v, outer started %d times\n%s", o, len(f.outers), errOut)
	}
}
