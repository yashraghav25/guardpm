//go:build integration

package integration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/yashraghav25/guardpm/internal/policy"
	"github.com/yashraghav25/guardpm/test/harness"
)

// Milestone M15: what a run does to guardpm.policy.json (spec D5), with
// real npm, real sandboxes and the fixture packages.

func readPolicy(t *testing.T, proj string) *policy.Policy {
	t.Helper()
	data := harness.Policy(t, proj)
	if data == nil {
		t.Fatal("no guardpm.policy.json")
	}
	p, err := policy.Load(data)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The upgrade pair: 1.0.0 needs nothing and is pinned automatically; 1.0.1
// now downloads a binary (and quietly tries to send NPM_TOKEN). It runs
// under 1.0.0's permissions (none), fails, and is reported as needing new
// permissions, with 1.0.0's approval kept for `guardpm approve` to extend.
func TestCIUpgradeNeedsNewPermissions(t *testing.T) {
	b, srv, _ := newBuilder(t)

	v1 := b.Project(harness.ProjectSpec{Deps: []string{"upgrade-target-1.0.0"}})
	r := b.Guardpm(guardpmBin, v1, nil, "ci")
	if r.Code != 0 {
		t.Fatalf("1.0.0: exit %d\nstdout: %s\nstderr: %s", r.Code, r.Stdout, r.Stderr)
	}
	mustContain(t, r.Stdout, "upgrade-target@1.0.0 new none passed → pinned",
		"guardpm.policy.json updated: pinned upgrade-target@1.0.0")
	pol := readPolicy(t, v1)
	e := pol.Packages["upgrade-target"]
	if e == nil || len(e.Pins) != 1 || e.Pins[0].Version != "1.0.0" || e.Pins[0].Integrity != lockIntegrity(t, v1, "upgrade-target") {
		t.Fatalf("policy after 1.0.0: %s", pol)
	}
	if len(e.Permissions.Network)+len(e.Permissions.Env) > 0 || e.Permissions.BuildTools || e.Permissions.ExecOwnFiles {
		t.Fatalf("an automatic pin granted permissions: %s", pol)
	}

	// The same project, upgraded: its committed policy comes along.
	v2 := b.Project(harness.ProjectSpec{Deps: []string{"upgrade-target-1.0.1"}})
	committed := harness.Policy(t, v1)
	if err := os.WriteFile(filepath.Join(v2, policy.FileName), committed, 0o644); err != nil {
		t.Fatal(err)
	}
	npmCanary := canary(t, "npm")
	r = b.Guardpm(guardpmBin, v2, []string{"NPM_TOKEN=" + npmCanary}, "ci")
	if r.Code != 1 {
		t.Fatalf("1.0.1: exit %d, want 1\nstdout: %s\nstderr: %s", r.Code, r.Stdout, r.Stderr)
	}
	mustContain(t, r.Stdout,
		"upgrade-target@1.0.1",
		"upgrade-target@1.0.1 (changed from 1.0.0): it failed with the permissions approved for 1.0.0 (none). It tried to contact "+testServerName+".",
		"guardpm approve upgrade-target --net "+testServerName,
		"This install is incomplete")
	if after := harness.Policy(t, v2); string(after) != string(committed) {
		t.Errorf("the policy changed after a blocked upgrade:\n%s", after)
	}
	if srv.Received(npmCanary) || len(srv.Requests()) != 0 {
		t.Errorf("the upgrade reached the network: %+v", srv.Requests())
	}
}

// Spec D17: an optional dependency whose script fails is removed, as npm ci
// would, and the install succeeds; it's still reported, and never pinned.
func TestCIRemovesAFailedOptionalDependency(t *testing.T) {
	b, _, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{Deps: []string{"writes-own-dir"}, Optional: []string{"optional-fails"}})
	r := b.Guardpm(guardpmBin, proj, nil, "ci")
	if r.Code != 0 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", r.Code, r.Stdout, r.Stderr)
	}
	mustContain(t, r.Stdout,
		"Removed optional dependencies (their install scripts failed; npm ci removes them too): optional-fails@1.0.0 (node_modules/optional-fails).",
		"optional-fails@1.0.0",
		"FAILED → needs approval (optional: removed)", "It's an optional dependency, so it was removed and the install went on",
		"1 of them failed in an optional dependency",
		"Done.")
	if _, err := os.Stat(filepath.Join(proj, "node_modules/optional-fails")); !os.IsNotExist(err) {
		t.Errorf("node_modules/optional-fails is still there (stat: %v)", err)
	}
	if _, ok := harness.ReadMarkers(t, proj)[harness.MarkerKey("writes-own-dir", "1.0.0", "postinstall")]; !ok {
		t.Error("the other package's script didn't run")
	}
	pol := readPolicy(t, proj)
	if _, ok := pol.Packages["optional-fails"]; ok {
		t.Errorf("a failed optional package was pinned: %s", pol)
	}
	if _, ok := pol.Packages["writes-own-dir"]; !ok {
		t.Errorf("the package that passed wasn't pinned: %s", pol)
	}
}

// Spec D5: under --frozen-policy, any change the run would make fails it,
// and the policy file isn't created or touched.
func TestCIFrozenPolicyChangesNothing(t *testing.T) {
	b, _, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{Deps: []string{"writes-own-dir"}})
	r := b.Guardpm(guardpmBin, proj, nil, "ci", "--frozen-policy")
	if r.Code != 1 {
		t.Fatalf("exit %d, want 1\nstdout: %s\nstderr: %s", r.Code, r.Stdout, r.Stderr)
	}
	mustContain(t, r.Stdout, "guardpm.policy.json would change (pinned writes-own-dir@1.0.0), but --frozen-policy left it untouched")
	if harness.Policy(t, proj) != nil {
		t.Error("--frozen-policy created the policy file")
	}

	// Once the pin is committed, the frozen run passes and changes nothing.
	if r := b.Guardpm(guardpmBin, proj, nil, "ci"); r.Code != 0 {
		t.Fatalf("unfrozen: exit %d\n%s\n%s", r.Code, r.Stdout, r.Stderr)
	}
	committed := harness.Policy(t, proj)
	r = b.Guardpm(guardpmBin, proj, nil, "ci", "--frozen-policy")
	if r.Code != 0 {
		t.Fatalf("frozen with the pin committed: exit %d\nstdout: %s\nstderr: %s", r.Code, r.Stdout, r.Stderr)
	}
	if string(harness.Policy(t, proj)) != string(committed) {
		t.Error("the policy changed under --frozen-policy")
	}
}
