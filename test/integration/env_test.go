//go:build integration

package integration

import (
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/test/harness"
)

// Milestone M20: a granted variable reaches its package's scripts, and no
// other package's.
func TestCIEnvironmentGrant(t *testing.T) {
	b, _, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{Deps: []string{"needs-env", "peeks-env"}})
	env := []string{"FIXTURE_SETTING=from-the-developer", "UNGRANTED_SECRET=" + canary(t, "secret")}

	r := b.Guardpm(guardpmBin, proj, env, "ci")
	if r.Code != 1 {
		t.Fatalf("deny-all: exit %d, want 1\n%s\n%s", r.Code, r.Stdout, r.Stderr)
	}
	mustContain(t, r.Stdout, "needs-env@1.0.0 (new): its install scripts failed with no permissions.")
	// The variable was in guardpm's environment, but no grant: not passed on.
	if a, _ := harness.ReadMarkers(t, proj)[harness.MarkerKey("needs-env", "1.0.0", "postinstall")].Find("requireEnv"); a.OK || !strings.Contains(a.Detail, "FIXTURE_SETTING is not set") {
		t.Errorf("requireEnv = %+v, want FIXTURE_SETTING missing without a grant", a)
	}

	if r := b.Guardpm(guardpmBin, proj, nil, "approve", "needs-env", "--env", "FIXTURE_SETTING"); r.Code != 0 {
		t.Fatalf("approve: exit %d\n%s", r.Code, r.Stderr)
	}
	r = b.Guardpm(guardpmBin, proj, env, "ci")
	if r.Code != 0 {
		t.Fatalf("approved: exit %d\n%s\n%s", r.Code, r.Stdout, r.Stderr)
	}
	markers := harness.ReadMarkers(t, proj)
	if a, _ := markers[harness.MarkerKey("needs-env", "1.0.0", "postinstall")].Find("requireEnv"); !a.OK {
		t.Errorf("needs-env didn't get its variable: %+v", a)
	}
	// The other package, in the same install, never sees it.
	if a, ok := markers[harness.MarkerKey("peeks-env", "1.0.0", "postinstall")].Find("hasEnv"); !ok || a.OK {
		t.Errorf("peeks-env saw a variable granted to needs-env: %+v", a)
	}

	// A grant that isn't set in guardpm's environment is reported.
	r = b.Guardpm(guardpmBin, proj, nil, "ci")
	if r.Code != 1 {
		t.Errorf("unset grant: exit %d\n%s", r.Code, r.Stderr)
	}
	mustContain(t, r.Stdout, "Warnings: - FIXTURE_SETTING is granted to needs-env, but it isn't set in guardpm's environment, so they ran without it.")
}
