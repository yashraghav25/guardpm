//go:build integration

package integration

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/test/harness"
)

// M22, end to end: the decoy watcher on the host sees a read from inside an
// inner sandbox, through both bind mounts, and the kill switch stops the
// whole install: slow-script, running alongside, never finishes.
func TestCIHardBlocksADecoyRead(t *testing.T) {
	b, _, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{Deps: []string{"reads-aws-decoy", "slow-script"}})
	r := b.Guardpm(guardpmBin, proj, nil, "ci")
	t.Logf("stdout:\n%s\nstderr:\n%s", r.Stdout, r.Stderr)
	if r.Code != 1 {
		t.Fatalf("exit %d, want 1 (a hard block)", r.Code)
	}
	mustContain(t, r.Stderr,
		"hard block: reads-aws-decoy@1.0.0 read the decoy credentials ~/.aws/credentials, so guardpm stopped the whole install at once")
	mustContain(t, r.Stdout,
		"reads-aws-decoy@1.0.0", "violation: it read the decoy credentials ~/.aws/credentials → blocked (no permission allows this)")
	// slow-script takes 2 seconds: it was killed before it could finish.
	if _, err := os.Stat(filepath.Join(proj, "node_modules/slow-script/.probe/postinstall.json")); !os.IsNotExist(err) {
		t.Errorf("slow-script finished after the hard block (stat: %v)", err)
	}
	if out, _ := exec.Command("pgrep", "-f", "^node probe.js").Output(); len(out) > 0 {
		t.Errorf("install-script processes still running after the hard block: pids %s", out)
	}
	if pol := harness.Policy(t, proj); strings.Contains(string(pol), "reads-aws-decoy") {
		t.Errorf("the credential reader got into the policy:\n%s", pol)
	}
}

// ~/.npmrc is a warning only (spec D10): the install succeeds, and the
// package is pinned as usual.
func TestCIWarnsOnADecoyNpmrcRead(t *testing.T) {
	b, _, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{Deps: []string{"reads-npmrc"}})
	r := b.Guardpm(guardpmBin, proj, nil, "ci")
	if r.Code != 0 {
		t.Fatalf("exit %d, want 0\n%s\n%s", r.Code, r.Stdout, r.Stderr)
	}
	mustContain(t, r.Stdout, "Warning: reads-npmrc@1.0.0 read the decoy ~/.npmrc.", "pinned automatically")
	if strings.Contains(r.Stdout+r.Stderr, "hard block") {
		t.Errorf("a warning was treated as a hard block:\n%s\n%s", r.Stdout, r.Stderr)
	}
	if pol := harness.Policy(t, proj); !strings.Contains(string(pol), "reads-npmrc") {
		t.Errorf("reads-npmrc wasn't pinned:\n%s", pol)
	}
}
