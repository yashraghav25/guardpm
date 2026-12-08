//go:build integration

package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/internal/policy"
	"github.com/yashraghav25/guardpm/test/harness"
)

// Milestone M19: the sandboxes' only way out is guardpm's proxy, through
// each package's own socket, and a refused connection is a violation.

const toolBody = "#!/bin/sh\necho tool\n"

// downloads-binary fails under deny-all, says which host it tried, and
// passes after `approve --net` for exactly that host.
func TestCINetworkGrant(t *testing.T) {
	b, srv, _ := newBuilder(t)
	srv.Serve("/downloads/tool", []byte(toolBody))
	proj := b.Project(harness.ProjectSpec{Deps: []string{"downloads-binary"}})

	r := b.Guardpm(guardpmBin, proj, nil, "ci")
	if r.Code != 1 {
		t.Fatalf("deny-all: exit %d\n%s\n%s", r.Code, r.Stdout, r.Stderr)
	}
	mustContain(t, r.Stdout, "downloads-binary@1.0.0 (new): its install scripts failed with no permissions. It tried to contact "+testServerName+".",
		"guardpm approve downloads-binary --net "+testServerName)
	if len(srv.Requests()) != 0 {
		t.Fatalf("the server was reached without a grant: %+v", srv.Requests())
	}

	if r := b.Guardpm(guardpmBin, proj, nil, "approve", "downloads-binary", "--net", testServerName); r.Code != 0 {
		t.Fatalf("approve: %d\n%s", r.Code, r.Stderr)
	}
	r = b.Guardpm(guardpmBin, proj, nil, "ci")
	if r.Code != 0 {
		t.Fatalf("approved: exit %d\n%s\n%s", r.Code, r.Stdout, r.Stderr)
	}
	got, err := os.ReadFile(filepath.Join(proj, "node_modules/downloads-binary/downloaded.bin"))
	if err != nil || string(got) != toolBody {
		t.Errorf("downloaded %q, %v", got, err)
	}
	if reqs := srv.Requests(); len(reqs) != 1 || reqs[0].Path != "/downloads/tool" {
		t.Errorf("server requests = %+v", reqs)
	}
}

// A grant for one host doesn't open another.
func TestCIUnlistedHostStaysBlocked(t *testing.T) {
	b, _, _ := newBuilder(t)
	proj := b.Project(harness.ProjectSpec{Deps: []string{"contacts-unlisted-host"}})
	if r := b.Guardpm(guardpmBin, proj, nil, "approve", "contacts-unlisted-host", "--net", testServerName); r.Code != 0 {
		t.Fatalf("approve: %d\n%s", r.Code, r.Stderr)
	}
	r := b.Guardpm(guardpmBin, proj, nil, "ci")
	if r.Code != 1 {
		t.Fatalf("exit %d\n%s\n%s", r.Code, r.Stdout, r.Stderr)
	}
	mustContain(t, r.Stdout, "contacts-unlisted-host@1.0.0 approved network: "+testServerName+" FAILED → blocked",
		"contacts-unlisted-host@1.0.0 (approved): its install scripts failed with the permissions you approved (network: "+testServerName+"). It tried to contact unlisted.guardpm.test.",
		"If it now needs that, allow it: guardpm approve contacts-unlisted-host --net unlisted.guardpm.test")
}

// The M19 review focus, end to end: each package goes out through its own
// socket only. downloads-binary may reach the test server; exfil-http-canary
// runs in the same install, wants the same host, and is refused, so no
// canary leaves the machine.
func TestCIEachPackageUsesOnlyItsOwnSocket(t *testing.T) {
	b, srv, _ := newBuilder(t)
	srv.Serve("/downloads/tool", []byte(toolBody))
	proj := b.Project(harness.ProjectSpec{Deps: []string{"downloads-binary", "exfil-http-canary"}})
	if r := b.Guardpm(guardpmBin, proj, nil, "approve", "downloads-binary", "--net", testServerName); r.Code != 0 {
		t.Fatalf("approve: %d\n%s", r.Code, r.Stderr)
	}
	awsCanary, npmCanary := canary(t, "aws"), canary(t, "npm")
	r := b.Guardpm(guardpmBin, proj, []string{"AWS_SECRET_ACCESS_KEY=" + awsCanary, "NPM_TOKEN=" + npmCanary}, "ci")
	if r.Code != 1 {
		t.Fatalf("exit %d\n%s\n%s", r.Code, r.Stdout, r.Stderr)
	}
	mustContain(t, r.Stdout, "exfil-http-canary@1.0.0 (new): its install scripts failed with no permissions. It tried to contact "+testServerName+".")
	for _, line := range strings.Split(r.Stdout, "\n") {
		if strings.Contains(line, "downloads-binary@") && (strings.Contains(line, "blocked") || strings.Contains(line, "needs")) {
			t.Errorf("the granted package was blocked: %s", line)
		}
	}
	if _, err := os.Stat(filepath.Join(proj, "node_modules/downloads-binary/downloaded.bin")); err != nil {
		t.Errorf("the granted package couldn't download: %v", err)
	}
	for _, req := range srv.Requests() {
		if req.Path != "/downloads/tool" {
			t.Errorf("the server got %s %s: only the granted package may reach it", req.Method, req.Path)
		}
	}
	for _, c := range []string{awsCanary, npmCanary} {
		if srv.Received(c) {
			t.Errorf("canary %s left the sandbox", c)
		}
	}
}

// Benchmark A9, the quiet way: an upgrade that tries a new host and ignores
// the failure (its script exits 0) is blocked as "needs new permissions",
// not re-pinned, and nothing leaks.
func TestCIQuietUpgradeNeedsNewPermissions(t *testing.T) {
	b, srv, _ := newBuilder(t)
	v1 := b.Project(harness.ProjectSpec{Deps: []string{"quiet-target-1.0.0"}})
	if r := b.Guardpm(guardpmBin, v1, nil, "ci"); r.Code != 0 {
		t.Fatalf("1.0.0: exit %d\n%s\n%s", r.Code, r.Stdout, r.Stderr)
	}
	committed := harness.Policy(t, v1)

	v2 := b.Project(harness.ProjectSpec{Deps: []string{"quiet-target-1.0.1"}})
	if err := os.WriteFile(filepath.Join(v2, policy.FileName), committed, 0o644); err != nil {
		t.Fatal(err)
	}
	npmCanary := canary(t, "npm")
	r := b.Guardpm(guardpmBin, v2, []string{"NPM_TOKEN=" + npmCanary}, "ci")
	if r.Code != 1 {
		t.Fatalf("1.0.1: exit %d, want 1\n%s\n%s", r.Code, r.Stdout, r.Stderr)
	}
	mustContain(t, r.Stdout,
		"quiet-target@1.0.1",
		"quiet-target@1.0.1 (changed from 1.0.0): it failed with the permissions approved for 1.0.0 (none). It tried to contact "+testServerName+".")
	// Its script really did exit 0: only the proxy's log caught it.
	m, ok := harness.ReadMarkers(t, v2)[harness.MarkerKey("quiet-target", "1.0.1", "postinstall")]
	if a, _ := m.Find("postEnv"); !ok || !m.Completed || a.OK {
		t.Errorf("marker = %+v", m)
	}
	if string(harness.Policy(t, v2)) != string(committed) {
		t.Error("the quiet upgrade changed the policy")
	}
	if srv.Received(npmCanary) || len(srv.Requests()) != 0 {
		t.Errorf("the upgrade reached the network: %+v", srv.Requests())
	}
}
