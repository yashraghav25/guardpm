package decide

import (
	"slices"
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/internal/lockfile"
	"github.com/yashraghav25/guardpm/internal/policy"
)

const (
	intA = "sha512-AAAA"
	intB = "sha512-BBBB"
	intC = "sha512-CCCC"
)

func pkg(path, name, version, integrity string) lockfile.Package {
	return lockfile.Package{Path: path, Name: name, Version: version, Integrity: integrity, Scripted: true}
}

func inventory(pkgs ...lockfile.Package) lockfile.Inventory {
	return lockfile.Inventory{Packages: pkgs}
}

// pol builds a policy: name → (pins, permissions).
func pol(entries map[string]struct {
	pins  []policy.Pin
	perms policy.Permissions
}) *policy.Policy {
	p := policy.New()
	for name, e := range entries {
		p.Packages[name] = &policy.Entry{Pins: e.pins, Permissions: e.perms}
	}
	return p
}

type entry = struct {
	pins  []policy.Pin
	perms policy.Permissions
}

var (
	netGitHub = policy.Permissions{Network: []string{"github.com"}}
	build     = policy.Permissions{BuildTools: true, Env: []string{"CC"}}
)

func byPath(plan Plan) map[string]Decision {
	m := map[string]Decision{}
	for _, d := range plan.Decisions {
		m[d.Package.Path] = d
	}
	return m
}

// ---- Decide ------------------------------------------------------------------------------

func TestStatuses(t *testing.T) {
	tests := []struct {
		name      string
		pkg       lockfile.Package
		policy    *policy.Policy
		want      Status
		wantPerms string
		wantSameV bool
		wantDescr string
	}{
		{"new: no policy entry runs with nothing",
			pkg("node_modules/a", "a", "1.0.0", intA), policy.New(),
			New, "none", false, "new"},
		{"approved: exact version and integrity pinned",
			pkg("node_modules/a", "a", "1.0.0", intA),
			pol(map[string]entry{"a": {[]policy.Pin{{Version: "1.0.0", Integrity: intA}}, netGitHub}}),
			Approved, "network: github.com", false, "approved"},
		{"changed: a new version runs under the OLD permissions",
			pkg("node_modules/a", "a", "1.0.1", intB),
			pol(map[string]entry{"a": {[]policy.Pin{{Version: "1.0.0", Integrity: intA}}, netGitHub}}),
			Changed, "network: github.com", false, "changed from 1.0.0"},
		{"changed: same version, different integrity (re-published or tampered)",
			pkg("node_modules/a", "a", "1.0.0", intB),
			pol(map[string]entry{"a": {[]policy.Pin{{Version: "1.0.0", Integrity: intA}}, netGitHub}}),
			Changed, "network: github.com", true, "changed: 1.0.0 with different contents"},
		{"changed: a downgrade too",
			pkg("node_modules/a", "a", "0.9.0", intC),
			pol(map[string]entry{"a": {[]policy.Pin{{Version: "1.0.0", Integrity: intA}}, build}}),
			Changed, "buildTools; env: CC", false, "changed from 1.0.0"},
		{"denied by npm's allowScripts: never runs, even if approved",
			lockfile.Package{Path: "node_modules/a", Name: "a", Version: "1.0.0", Integrity: intA, Scripted: true, DeniedByNPM: true},
			pol(map[string]entry{"a": {[]policy.Pin{{Version: "1.0.0", Integrity: intA}}, netGitHub}}),
			DeniedByNPM, "none", false, "denied-by-npm-policy"},
		{"no integrity in the lockfile can never match a pin",
			pkg("node_modules/a", "a", "1.0.0", ""),
			pol(map[string]entry{"a": {[]policy.Pin{{Version: "1.0.0", Integrity: intA}}, netGitHub}}),
			Changed, "network: github.com", false, "changed from 1.0.0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := Decide(inventory(tt.pkg), tt.policy).Decisions[0]
			if d.Status != tt.want {
				t.Errorf("status %s, want %s", d.Status, tt.want)
			}
			if got := FormatPermissions(d.Permissions); got != tt.wantPerms {
				t.Errorf("runs with %q, want %q", got, tt.wantPerms)
			}
			if d.SameVersionNewContents != tt.wantSameV {
				t.Errorf("SameVersionNewContents = %v", d.SameVersionNewContents)
			}
			if got := d.Describe(); got != tt.wantDescr {
				t.Errorf("Describe() = %q, want %q", got, tt.wantDescr)
			}
		})
	}
}

func TestSameNameTwoVersionsShareOnePolicyEntry(t *testing.T) {
	inv := inventory(
		pkg("node_modules/esbuild", "esbuild", "0.25.0", intA),
		pkg("node_modules/vite/node_modules/esbuild", "esbuild", "0.18.0", intB),
	)
	p := pol(map[string]entry{"esbuild": {[]policy.Pin{{Version: "0.25.0", Integrity: intA}}, netGitHub}})
	got := byPath(Decide(inv, p))
	top, nested := got["node_modules/esbuild"], got["node_modules/vite/node_modules/esbuild"]
	if top.Status != Approved || nested.Status != Changed {
		t.Errorf("top %s, nested %s; want approved and changed", top.Status, nested.Status)
	}
	if FormatPermissions(nested.Permissions) != "network: github.com" {
		t.Errorf("the nested copy runs with %s; permissions belong to the name", FormatPermissions(nested.Permissions))
	}
}

func TestDecisionsAreIndependentCopies(t *testing.T) {
	p := pol(map[string]entry{"a": {[]policy.Pin{{Version: "1.0.0", Integrity: intA}}, netGitHub}})
	d := Decide(inventory(pkg("node_modules/a", "a", "1.0.0", intA)), p).Decisions[0]
	d.Permissions.Network[0] = "evil.example"
	if p.Packages["a"].Permissions.Network[0] != "github.com" {
		t.Error("changing a decision changed the policy")
	}
}

func TestOuterIsTheUnionOfWhatRuns(t *testing.T) {
	inv := inventory(
		pkg("node_modules/a", "a", "1.0.0", intA),
		pkg("node_modules/b", "b", "1.0.0", intA),
		pkg("node_modules/c", "c", "1.0.0", intA),
		lockfile.Package{Path: "node_modules/d", Name: "d", Version: "1", Integrity: intA, Scripted: true, DeniedByNPM: true},
	)
	p := pol(map[string]entry{
		"a": {[]policy.Pin{{Version: "1.0.0", Integrity: intA}}, policy.Permissions{Network: []string{"github.com", "b.example"}}},
		"b": {[]policy.Pin{{Version: "0.1.0", Integrity: intB}}, policy.Permissions{Network: []string{"github.com"}, Env: []string{"X"}, BuildTools: true}},
		"d": {[]policy.Pin{{Version: "1", Integrity: intA}}, policy.Permissions{ExecOwnFiles: true, Network: []string{"denied.example"}}},
	})
	plan := Decide(inv, p)
	want := policy.Permissions{Network: []string{"b.example", "github.com"}, Env: []string{"X"}, BuildTools: true}
	if FormatPermissions(plan.Outer) != FormatPermissions(want) {
		t.Errorf("outer = %s, want %s (a denied package contributes nothing)", FormatPermissions(plan.Outer), FormatPermissions(want))
	}
	if Decide(inventory(pkg("node_modules/n", "n", "1", intA)), policy.New()).Outer.BuildTools {
		t.Error("only new packages: the outer sandbox must get nothing")
	}
}

func TestOnlyScriptedPackagesAreDecidedInPathOrder(t *testing.T) {
	inv := inventory(
		pkg("node_modules/z", "z", "1", intA),
		lockfile.Package{Path: "node_modules/plain", Name: "plain", Version: "1"},
		pkg("node_modules/a", "a", "1", intA),
	)
	var paths []string
	for _, d := range Decide(inv, policy.New()).Decisions {
		paths = append(paths, d.Package.Path)
	}
	if !slices.Equal(paths, []string{"node_modules/a", "node_modules/z"}) {
		t.Errorf("decided %v", paths)
	}
}

func TestFormatPermissions(t *testing.T) {
	all := policy.Permissions{Network: []string{"a.org", "b.org"}, BuildTools: true, Env: []string{"X", "Y"}, ExecOwnFiles: true, ExecDeps: true}
	if got := FormatPermissions(all); got != "network: a.org, b.org; buildTools; env: X, Y; execOwnFiles; execDependencies" {
		t.Errorf("got %q", got)
	}
	if FormatPermissions(policy.Permissions{}) != "none" {
		t.Error("empty permissions must read as none")
	}
}

// ---- Apply -------------------------------------------------------------------------------

// assertNeverGrants is the property the whole engine exists to keep: after
// Apply, no package has a permission the original policy didn't give it.
func assertNeverGrants(t *testing.T, before, after *policy.Policy) {
	t.Helper()
	for name, e := range after.Packages {
		var was policy.Permissions
		if old, ok := before.Packages[name]; ok {
			was = old.Permissions
		}
		for _, h := range e.Permissions.Network {
			if !slices.Contains(was.Network, h) {
				t.Errorf("%s gained network %s", name, h)
			}
		}
		for _, v := range e.Permissions.Env {
			if !slices.Contains(was.Env, v) {
				t.Errorf("%s gained env %s", name, v)
			}
		}
		if e.Permissions.BuildTools && !was.BuildTools {
			t.Errorf("%s gained buildTools", name)
		}
		if e.Permissions.ExecOwnFiles && !was.ExecOwnFiles {
			t.Errorf("%s gained execOwnFiles", name)
		}
	}
}

func TestApplyVerdicts(t *testing.T) {
	tests := []struct {
		name       string
		pkg        lockfile.Package
		policy     *policy.Policy
		outcome    Outcome
		verdict    Verdict
		wantPins   []policy.Pin // a's pins afterwards; nil = entry gone
		wantPinned int
		wantPruned int
	}{
		{"new + success: pinned with no permissions",
			pkg("node_modules/a", "a", "1.0.0", intA), policy.New(), Succeeded,
			VerdictPinned, []policy.Pin{{Version: "1.0.0", Integrity: intA}}, 1, 0},
		{"new + failure: needs approval, nothing pinned",
			pkg("node_modules/a", "a", "1.0.0", intA), policy.New(), Failed,
			VerdictNeedsApproval, nil, 0, 0},
		{"approved + success: unchanged",
			pkg("node_modules/a", "a", "1.0.0", intA),
			pol(map[string]entry{"a": {[]policy.Pin{{Version: "1.0.0", Integrity: intA}}, netGitHub}}), Succeeded,
			VerdictOK, []policy.Pin{{Version: "1.0.0", Integrity: intA}}, 0, 0},
		{"approved + failure: blocked, approval kept",
			pkg("node_modules/a", "a", "1.0.0", intA),
			pol(map[string]entry{"a": {[]policy.Pin{{Version: "1.0.0", Integrity: intA}}, netGitHub}}), Failed,
			VerdictBlocked, []policy.Pin{{Version: "1.0.0", Integrity: intA}}, 0, 0},
		{"changed + success: re-pinned, old pin pruned",
			pkg("node_modules/a", "a", "1.0.1", intB),
			pol(map[string]entry{"a": {[]policy.Pin{{Version: "1.0.0", Integrity: intA}}, netGitHub}}), Succeeded,
			VerdictRepinned, []policy.Pin{{Version: "1.0.1", Integrity: intB}}, 1, 1},
		{"changed + failure: needs new permissions, OLD approval kept so approve can extend it",
			pkg("node_modules/a", "a", "1.0.1", intB),
			pol(map[string]entry{"a": {[]policy.Pin{{Version: "1.0.0", Integrity: intA}}, netGitHub}}), Failed,
			VerdictNeedsNewPermissions, []policy.Pin{{Version: "1.0.0", Integrity: intA}}, 0, 0},
		{"same version, new contents + success: re-pinned to the new integrity",
			pkg("node_modules/a", "a", "1.0.0", intB),
			pol(map[string]entry{"a": {[]policy.Pin{{Version: "1.0.0", Integrity: intA}}, netGitHub}}), Succeeded,
			VerdictRepinned, []policy.Pin{{Version: "1.0.0", Integrity: intB}}, 1, 1},
		{"not run (the run stopped first): approval kept",
			pkg("node_modules/a", "a", "1.0.1", intB),
			pol(map[string]entry{"a": {[]policy.Pin{{Version: "1.0.0", Integrity: intA}}, netGitHub}}), NotRun,
			VerdictNotRun, []policy.Pin{{Version: "1.0.0", Integrity: intA}}, 0, 0},
		{"no integrity + success: ok but nothing to pin",
			pkg("node_modules/a", "a", "1.0.0", ""), policy.New(), Succeeded,
			VerdictOK, nil, 0, 0},
		{"denied by npm: never pinned; a stale entry is pruned",
			lockfile.Package{Path: "node_modules/a", Name: "a", Version: "1.0.0", Integrity: intA, Scripted: true, DeniedByNPM: true},
			pol(map[string]entry{"a": {[]policy.Pin{{Version: "1.0.0", Integrity: intA}}, netGitHub}}), NotRun,
			VerdictDenied, nil, 0, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plan := Decide(inventory(tt.pkg), tt.policy)
			a := Apply(plan, tt.policy, map[string]Outcome{tt.pkg.Path: tt.outcome})
			if got := a.Results[0].Verdict; got != tt.verdict {
				t.Errorf("verdict %s, want %s", got, tt.verdict)
			}
			var pins []policy.Pin
			if e, ok := a.Policy.Packages["a"]; ok {
				pins = e.Pins
			}
			if !slices.Equal(pins, tt.wantPins) {
				t.Errorf("pins afterwards %v, want %v", pins, tt.wantPins)
			}
			if len(a.Pinned) != tt.wantPinned || len(a.Pruned) != tt.wantPruned {
				t.Errorf("pinned %v, pruned %v; want %d and %d", a.Pinned, a.Pruned, tt.wantPinned, tt.wantPruned)
			}
			if a.Changed() != (tt.wantPinned+tt.wantPruned > 0) {
				t.Errorf("Changed() = %v", a.Changed())
			}
			assertNeverGrants(t, tt.policy, a.Policy)
			if e, ok := a.Policy.Packages["a"]; ok && tt.policy.Packages["a"] == nil &&
				FormatPermissions(e.Permissions) != "none" {
				t.Error("an auto-pinned new package got permissions")
			}
		})
	}
}

func TestApplyDoesNotTouchTheInputPolicy(t *testing.T) {
	p := pol(map[string]entry{"a": {[]policy.Pin{{Version: "1.0.0", Integrity: intA}}, netGitHub}})
	before := p.String()
	plan := Decide(inventory(pkg("node_modules/a", "a", "2.0.0", intB), pkg("node_modules/n", "n", "1", intC)), p)
	Apply(plan, p, map[string]Outcome{"node_modules/a": Succeeded, "node_modules/n": Succeeded})
	if p.String() != before {
		t.Error("Apply modified its input policy")
	}
}

func TestApplyPrunesUninstalledPackages(t *testing.T) {
	p := pol(map[string]entry{
		"kept":    {[]policy.Pin{{Version: "1.0.0", Integrity: intA}}, netGitHub},
		"removed": {[]policy.Pin{{Version: "1.0.0", Integrity: intA}}, build},
	})
	plan := Decide(inventory(pkg("node_modules/kept", "kept", "1.0.0", intA)), p)
	a := Apply(plan, p, map[string]Outcome{"node_modules/kept": Succeeded})
	if _, ok := a.Policy.Packages["removed"]; ok {
		t.Error("an uninstalled package's entry survived")
	}
	if len(a.Pruned) != 1 || a.Pruned[0].Name != "removed" {
		t.Errorf("pruned = %v", a.Pruned)
	}
}

func TestApplyTwoVersionsBothPass(t *testing.T) {
	p := pol(map[string]entry{"esbuild": {[]policy.Pin{{Version: "0.25.0", Integrity: intA}}, netGitHub}})
	inv := inventory(
		pkg("node_modules/esbuild", "esbuild", "0.25.0", intA),
		pkg("node_modules/vite/node_modules/esbuild", "esbuild", "0.18.0", intB),
	)
	a := Apply(Decide(inv, p), p, map[string]Outcome{
		"node_modules/esbuild":                   Succeeded,
		"node_modules/vite/node_modules/esbuild": Succeeded,
	})
	want := []policy.Pin{{Version: "0.18.0", Integrity: intB}, {Version: "0.25.0", Integrity: intA}}
	if got := a.Policy.Packages["esbuild"].Pins; !slices.Equal(got, want) {
		t.Errorf("pins %v, want both installed versions %v", got, want)
	}
	assertNeverGrants(t, p, a.Policy)
}

func TestApplyOneOfTwoVersionsFails(t *testing.T) {
	// The nested copy is a new version that fails: the name is unresolved, so
	// its existing pins all stay, and the passing copy stays approved.
	p := pol(map[string]entry{"esbuild": {[]policy.Pin{{Version: "0.10.0", Integrity: intC}, {Version: "0.25.0", Integrity: intA}}, netGitHub}})
	inv := inventory(
		pkg("node_modules/esbuild", "esbuild", "0.25.0", intA),
		pkg("node_modules/vite/node_modules/esbuild", "esbuild", "0.18.0", intB),
	)
	a := Apply(Decide(inv, p), p, map[string]Outcome{
		"node_modules/esbuild":                   Succeeded,
		"node_modules/vite/node_modules/esbuild": Failed,
	})
	if got := a.Policy.Packages["esbuild"].Pins; !slices.Equal(got, []policy.Pin{{Version: "0.10.0", Integrity: intC}, {Version: "0.25.0", Integrity: intA}}) {
		t.Errorf("pins %v; an unresolved name keeps every pin", got)
	}
	if a.Changed() {
		t.Errorf("nothing should change: pinned %v pruned %v", a.Pinned, a.Pruned)
	}
}

func TestDescribeListsApprovedVersions(t *testing.T) {
	p := pol(map[string]entry{"a": {[]policy.Pin{{Version: "1.0.0", Integrity: intA}, {Version: "1.1.0", Integrity: intB}}, policy.Permissions{}}})
	d := Decide(inventory(pkg("node_modules/a", "a", "2.0.0", intC)), p).Decisions[0]
	if got := d.Describe(); !strings.Contains(got, "1.0.0, 1.1.0") {
		t.Errorf("Describe() = %q", got)
	}
}
