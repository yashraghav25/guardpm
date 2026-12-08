package approve

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/internal/policy"
)

// machine stands in for allow.CheckProgram on a system where "fetchit" is
// nc under another name and "jq" isn't installed.
func machine(name string) (bool, error) {
	switch name {
	case "fetchit":
		return false, errors.New("fetchit: /usr/bin/nc.openbsd is nc, which can't be granted")
	case "jq":
		return true, nil
	}
	return false, nil
}

func TestApproveProgramRefusals(t *testing.T) {
	inv := inventory(pkg("node_modules/a", "a", "1.0.0", true))
	for program, want := range map[string]string{
		"curl":            "--allow-program curl: curl can't be granted",
		"python3.12":      "--allow-program python3.12: python3.12 looks like",
		"gcc":             "grant --build-tools instead",
		"sudo":            "privileges",
		"/usr/bin/whoami": "is a path",
		"cat":             "--allow-program cat: every install script may already run it",
		"touch":           "every install script may already run it",
		"fetchit":         "--allow-program fetchit: fetchit: /usr/bin/nc.openbsd is nc",
	} {
		_, err := Apply(inv, policy.New(), Request{Name: "a", Grant: policy.Permissions{Programs: []string{program}}, CheckProgram: machine})
		if got := refusal(t, err); !strings.Contains(got, want) {
			t.Errorf("%s: problems %q don't mention %q", program, got, want)
		}
	}
}

func TestApproveProgram(t *testing.T) {
	inv := inventory(pkg("node_modules/a", "a", "1.0.0", true))
	res, err := Apply(inv, policy.New(), Request{Name: "a", Grant: policy.Permissions{Programs: []string{"whoami", "jq"}}, CheckProgram: machine})
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Policy.Packages["a"].Permissions.Programs; !slices.Equal(got, []string{"jq", "whoami"}) {
		t.Errorf("programs = %v", got)
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "jq isn't installed on this machine") {
		t.Errorf("warnings = %v", res.Warnings)
	}
	if res.Describe() != "programs: jq, whoami" {
		t.Errorf("Describe = %q", res.Describe())
	}
	// Merged on a second approve, never replaced.
	res2, err := Apply(inv, res.Policy, Request{Name: "a", Grant: policy.Permissions{Programs: []string{"file"}}, CheckProgram: machine})
	if err != nil || !slices.Equal(res2.Policy.Packages["a"].Permissions.Programs, []string{"file", "jq", "whoami"}) {
		t.Errorf("second approve: %v, %v", res2.Policy.Packages["a"], err)
	}
}
