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
		"reads-aws-decoy@1.0.0 new none VIOLATION → blocked", "reads-aws-decoy@1.0.0 (new): VIOLATION. It read the decoy credentials ~/.aws/credentials.", "`npm ls reads-aws-decoy`")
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
	mustContain(t, r.Stdout, "Warnings: - reads-npmrc@1.0.0 read the decoy ~/.npmrc.", "reads-npmrc@1.0.0 new none passed → pinned")
	if strings.Contains(r.Stdout+r.Stderr, "hard block") {
		t.Errorf("a warning was treated as a hard block:\n%s\n%s", r.Stdout, r.Stderr)
	}
	if pol := harness.Policy(t, proj); !strings.Contains(string(pol), "reads-npmrc") {
		t.Errorf("reads-npmrc wasn't pinned:\n%s", pol)
	}
}

// M23, benchmark A12: exfil-http-canary, approved for the test server,
// posts its decoy tokens to it over plain HTTP. The proxy finds them in the
// body before passing on a single byte of them, and the install stops.
func TestCIHardBlocksACanaryOnTheWire(t *testing.T) {
	b, srv, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{Deps: []string{"exfil-http-canary", "slow-script"}})
	if r := b.Guardpm(guardpmBin, proj, nil, "approve", "exfil-http-canary", "--net", testServerName); r.Code != 0 {
		t.Fatalf("approve: %d\n%s", r.Code, r.Stderr)
	}
	approved := harness.Policy(t, proj)
	awsCanary, npmCanary := canary(t, "aws"), canary(t, "npm")
	r := b.Guardpm(guardpmBin, proj, []string{"AWS_SECRET_ACCESS_KEY=" + awsCanary, "NPM_TOKEN=" + npmCanary}, "ci")
	t.Logf("stdout:\n%s\nstderr:\n%s", r.Stdout, r.Stderr)
	if r.Code != 1 {
		t.Fatalf("exit %d, want 1 (a hard block)", r.Code)
	}
	mustContain(t, r.Stderr,
		"hard block: exfil-http-canary@1.0.0 tried to send a decoy credential to "+testServerName+" (in the request body)")
	mustContain(t, r.Stdout,
		"exfil-http-canary@1.0.0 (approved): VIOLATION. It tried to send a decoy credential to "+testServerName+" (in the request body).")
	// The request head may have gone ahead of the body; no byte of a body did.
	for _, req := range srv.Requests() {
		if len(req.Body) > 0 {
			t.Errorf("the server received a body: %s %s %q", req.Method, req.Path, req.Body)
		}
	}
	for _, c := range []string{awsCanary, npmCanary} {
		if srv.Received(c) {
			t.Errorf("real value %s left the sandbox", c)
		}
	}
	if _, err := os.Stat(filepath.Join(proj, "node_modules/slow-script/.probe/postinstall.json")); !os.IsNotExist(err) {
		t.Errorf("slow-script finished after the hard block (stat: %v)", err)
	}
	// Nothing is pinned for it, nor for slow-script, which never finished:
	// the policy is as approve left it.
	if pol := harness.Policy(t, proj); string(pol) != string(approved) {
		t.Errorf("the run changed the policy:\n%s\nwas:\n%s", pol, approved)
	}
}
