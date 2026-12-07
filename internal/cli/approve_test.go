package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/internal/policy"
)

func TestParseApprove(t *testing.T) {
	r, err := parseApprove([]string{"--net", "a.example", "esbuild", "--net=b.example", "--env", "X_ONE", "--env=X_TWO", "--build-tools", "--exec-own", "--note", "why"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "esbuild" || !slices.Equal(r.Grant.Network, []string{"a.example", "b.example"}) || !slices.Equal(r.Grant.Env, []string{"X_ONE", "X_TWO"}) ||
		!r.Grant.BuildTools || !r.Grant.ExecOwnFiles || r.Note != "why" || !r.NoteGiven {
		t.Errorf("request = %+v", r)
	}
	if r, err := parseApprove([]string{"esbuild", "--note="}); err != nil || !r.NoteGiven || r.Note != "" {
		t.Errorf("an empty note clears it: %+v, %v", r, err)
	}
	for _, args := range [][]string{
		{},
		{"--net", "a.example"},
		{"a", "b"},
		{"a", "--net"},
		{"a", "--build-tools=false"},
		{"a", "--netx", "h"},
		{"a", "-n", "h"},
		{"a", "--all"},
	} {
		if _, err := parseApprove(args); err == nil {
			t.Errorf("%q: accepted", args)
		}
	}
}

func approveProject(t *testing.T) string {
	t.Helper()
	inProject(t, map[string]string{
		"package.json": `{"name":"app","version":"1.0.0"}`,
		"package-lock.json": `{"lockfileVersion":3,"packages":{"":{},` +
			`"node_modules/esbuild":{"version":"0.25.0","integrity":"sha512-` + strings.Repeat("A", 86) + `==","hasInstallScript":true},` +
			`"node_modules/left-pad":{"version":"1.3.0","integrity":"sha512-` + strings.Repeat("B", 86) + `=="}}}`,
		"node_modules/.package-lock.json":    `{}`,
		"node_modules/esbuild/package.json":  `{"name":"esbuild","version":"0.25.0","scripts":{"postinstall":"node install.js"}}`,
		"node_modules/left-pad/package.json": `{"name":"left-pad","version":"1.3.0"}`,
	})
	dir, _ := getwd()
	return dir
}

func TestApproveCommand(t *testing.T) {
	dir := approveProject(t)
	code, stdout, stderr := run("approve", "esbuild", "--net", "registry.npmjs.org", "--note", "downloads its binary")
	if code != ExitOK {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	for _, s := range []string{"Approved esbuild (pinned 0.25.0).", "Its install scripts now run with: network: registry.npmjs.org.", "Nothing was run. Run `guardpm ci`"} {
		if !strings.Contains(stdout, s) {
			t.Errorf("stdout doesn't contain %q:\n%s", s, stdout)
		}
	}
	pol, exists, err := policy.ReadFile(dir)
	if err != nil || !exists {
		t.Fatalf("policy: %v (exists %v)", err, exists)
	}
	e := pol.Packages["esbuild"]
	if e == nil || len(e.Pins) != 1 || !slices.Equal(e.Permissions.Network, []string{"registry.npmjs.org"}) || e.Note != "downloads its binary" {
		t.Errorf("policy: %s", pol)
	}
	written, _ := os.ReadFile(filepath.Join(dir, policy.FileName))

	// Again: nothing changes, and the file isn't rewritten.
	code, stdout, _ = run("approve", "esbuild", "--net", "registry.npmjs.org")
	if again, _ := os.ReadFile(filepath.Join(dir, policy.FileName)); code != ExitOK || !strings.Contains(stdout, "already approved") || string(again) != string(written) {
		t.Errorf("second approve: exit %d, stdout %q", code, stdout)
	}

	// --exec-own on top of the network grant: allowed, with a warning.
	code, _, stderr = run("approve", "esbuild", "--exec-own")
	if code != ExitOK || !strings.Contains(stderr, "warning: esbuild may now both reach the network") {
		t.Errorf("exec-own: exit %d, stderr %q", code, stderr)
	}
}

// A refused approve leaves the policy exactly as it was.
func TestApproveRefusalsChangeNothing(t *testing.T) {
	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{"esbuild", "--net", "*.npmjs.org"}, "wildcard"},
		{[]string{"esbuild", "--env", "AWS_SECRET_ACCESS_KEY"}, "guardpm sets it itself"},
		{[]string{"left-pad"}, "left-pad has no install scripts"},
		{[]string{"esbiuld"}, "Did you mean esbuild?"},
		{[]string{"esbuild", "--frozen"}, "unknown option"},
	} {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			dir := approveProject(t)
			before := []byte(`{"packages":{},"schemaVersion":1}` + "\n")
			os.WriteFile(filepath.Join(dir, policy.FileName), before, 0o644)
			code, stdout, stderr := run(append([]string{"approve"}, tt.args...)...)
			if code != ExitEnvUsage || !strings.Contains(stderr, tt.want) || stdout != "" {
				t.Errorf("exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
			}
			if after, _ := os.ReadFile(filepath.Join(dir, policy.FileName)); string(after) != string(before) {
				t.Errorf("the policy changed:\n%s", after)
			}
		})
	}
}

func TestApproveRefusesAnInvalidPolicy(t *testing.T) {
	dir := approveProject(t)
	os.WriteFile(filepath.Join(dir, policy.FileName), []byte(`{"packages": 1}`), 0o644)
	code, _, stderr := run("approve", "esbuild")
	if code != ExitEnvUsage || !strings.Contains(stderr, "guardpm.policy.json") {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
}
