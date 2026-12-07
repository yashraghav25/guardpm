//go:build integration

package integration

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/yashraghav25/guardpm/internal/policy"
	"github.com/yashraghav25/guardpm/test/harness"
)

// Milestone M16: the human half of the loop. An upgrade is blocked as
// "needs new permissions"; `guardpm approve` grants exactly what's asked and
// pins the installed version; the next run sees it as approved. (Grants are
// recorded now and enforced from M17 on, so this checks the plan, not a run.)
func TestApproveAfterABlockedUpgrade(t *testing.T) {
	b, _, _ := newBuilder(t)
	v1 := b.Project(harness.ProjectSpec{Deps: []string{"upgrade-target-1.0.0"}})
	if r := b.Guardpm(guardpmBin, v1, nil, "ci"); r.Code != 0 {
		t.Fatalf("1.0.0: exit %d\n%s\n%s", r.Code, r.Stdout, r.Stderr)
	}
	v2 := b.Project(harness.ProjectSpec{Deps: []string{"upgrade-target-1.0.1"}})
	if err := os.WriteFile(filepath.Join(v2, policy.FileName), harness.Policy(t, v1), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := b.Guardpm(guardpmBin, v2, nil, "ci"); r.Code != 1 {
		t.Fatalf("1.0.1: exit %d, want 1\n%s\n%s", r.Code, r.Stdout, r.Stderr)
	}

	// A bad grant is refused and changes nothing.
	before := harness.Policy(t, v2)
	r := b.Guardpm(guardpmBin, v2, nil, "approve", "upgrade-target", "--net", "*.guardpm.test", "--env", "NPM_TOKEN")
	if r.Code != 2 {
		t.Fatalf("bad grant: exit %d\n%s\n%s", r.Code, r.Stdout, r.Stderr)
	}
	mustContain(t, r.Stderr, "nothing was changed", "--net *.guardpm.test", "wildcard", "--env NPM_TOKEN")
	if string(harness.Policy(t, v2)) != string(before) {
		t.Error("a refused approve changed the policy")
	}

	r = b.Guardpm(guardpmBin, v2, nil, "approve", "upgrade-target", "--net", "downloads.guardpm.test", "--note", "1.0.1 downloads its tool")
	if r.Code != 0 {
		t.Fatalf("approve: exit %d\n%s\n%s", r.Code, r.Stdout, r.Stderr)
	}
	mustContain(t, r.Stdout, "Approved upgrade-target (pinned 1.0.1).", "network: downloads.guardpm.test")
	pol := readPolicy(t, v2)
	e := pol.Packages["upgrade-target"]
	if e == nil || len(e.Pins) != 2 || !slices.Equal(e.Permissions.Network, []string{"downloads.guardpm.test"}) || e.Note != "1.0.1 downloads its tool" {
		t.Fatalf("policy after approve: %s", pol)
	}
	if e.Pins[1].Version != "1.0.1" || e.Pins[1].Integrity != lockIntegrity(t, v2, "upgrade-target") {
		t.Errorf("1.0.1 pinned as %+v", e.Pins[1])
	}

	r = b.Guardpm(guardpmBin, v2, nil, "ci", "--plan")
	if r.Code != 0 {
		t.Fatalf("plan: exit %d\n%s\n%s", r.Code, r.Stdout, r.Stderr)
	}
	mustContain(t, r.Stdout, "upgrade-target@1.0.1", "approved", "network: downloads.guardpm.test")
}

func TestApproveRefusesWhatIsntInstalled(t *testing.T) {
	b, _, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{Deps: []string{"writes-own-dir", "no-script"}})
	if r := b.Npm(proj, "ci", "--ignore-scripts"); r.Code != 0 {
		t.Fatal(r.Stderr)
	}
	for _, c := range []struct{ name, want string }{
		{"writes-own-dri", "Did you mean writes-own-dir?"},
		{"no-script", "no-script has no install scripts, so there's nothing to approve"},
	} {
		r := b.Guardpm(guardpmBin, proj, nil, "approve", c.name)
		if r.Code != 2 {
			t.Errorf("%s: exit %d\n%s", c.name, r.Code, r.Stderr)
		}
		mustContain(t, r.Stderr, c.want)
	}
	if harness.Policy(t, proj) != nil {
		t.Error("a refused approve created the policy file")
	}
}
