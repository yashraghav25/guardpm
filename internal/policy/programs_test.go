package policy

import (
	"slices"
	"strings"
	"testing"
)

// M17c review focus: a program name must never become a way to run a
// network tool, another interpreter or anything privileged. These rules hold
// for `approve` and for the policy file itself.
func TestValidProgram(t *testing.T) {
	for _, ok := range []string{"whoami", "jq", "file", "patch", "zip", "unzstd", "x86_64-linux-gnu-strip", "uuidgen", "tput"} {
		if err := ValidProgram(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for name, want := range map[string]string{
		"/usr/bin/whoami": "is a path",
		"./tool":          "is a path",
		"":                "isn't a program name",
		"-rf":             "isn't a program name",
		"who ami":         "isn't a program name",
		"curl":            "network",
		"wget":            "network",
		"ssh":             "network",
		"git":             "network",
		"bash":            "another shell",
		"sudo":            "privileges",
		"npx":             "downloads and runs packages",
		"gcc":             "grant --build-tools instead",
		"make":            "grant --build-tools instead",
		// Versions, targets and relatives an exact list would miss:
		"python3.12":              "looks like a shell, interpreter",
		"perl5.38":                "looks like",
		"ruby3.2":                 "looks like",
		"php8.3":                  "looks like",
		"lua5.4":                  "looks like",
		"bash5":                   "looks like",
		"gcc-13":                  "looks like",
		"x86_64-linux-gnu-gcc-13": "looks like",
		"clang-17":                "looks like",
		"ld.bfd":                  "looks like",
		"nc.openbsd":              "looks like",
		"nc.traditional":          "looks like",
		"netcat-openbsd":          "looks like",
		"curl-impersonate":        "looks like",
		"python3-config":          "looks like",
		"clang++-17":              "looks like",
		"ncat":                    "network",
		"deno":                    "looks like",
		"bun":                     "looks like",
		"nodejs":                  "looks like",
		"tclsh8.6":                "looks like",
		"Python3":                 "looks like",
	} {
		if err := ValidProgram(name); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: err = %v, want %q", name, err, want)
		}
	}
}

// A hand-edited policy meets the same refusals when guardpm loads it.
func TestLoadRefusesForbiddenProgramGrants(t *testing.T) {
	data := `{"schemaVersion": 1, "packages": {"esbuild": {
	  "pins": [{"version": "0.25.0", "integrity": "sha512-` + strings.Repeat("A", 86) + `=="}],
	  "permissions": {"network": [], "buildTools": false, "env": [], "execOwnFiles": false,
	                  "programs": ["jq", "curl", "/usr/bin/whoami", "python3.12"]}}}}`
	_, err := Load([]byte(data))
	got := ""
	if err != nil {
		got = err.Error()
	}
	for _, want := range []string{
		"packages.esbuild.permissions.programs[1]: curl can't be granted",
		"packages.esbuild.permissions.programs[2]: \"/usr/bin/whoami\" is a path",
		"packages.esbuild.permissions.programs[3]: python3.12 looks like",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("errors don't mention %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "programs[0]") {
		t.Error("jq was refused")
	}
}

func TestProgramGrants(t *testing.T) {
	p := New()
	pin := Pin{Version: "1.0.0", Integrity: "sha512-" + strings.Repeat("A", 86) + "=="}
	p.AddPin("a", pin)
	base := p.Clone()
	if !p.Grant("a", Permissions{Programs: []string{"whoami", "jq"}}) {
		t.Fatal("Grant reported no change")
	}
	if p.Grant("a", Permissions{Programs: []string{"jq"}}) {
		t.Error("granting jq again reported a change")
	}
	p.Grant("a", Permissions{Programs: []string{"file"}})
	if got := p.Packages["a"].Permissions.Programs; !slices.Equal(got, []string{"file", "jq", "whoami"}) {
		t.Errorf("programs = %v, want merged and sorted", got)
	}
	// Widens sees a new program like any other grant (M15's guard).
	if got := Widens(base, p); !slices.Equal(got, []string{"a"}) {
		t.Errorf("Widens = %v", got)
	}
	if got := Widens(p, base); len(got) != 0 {
		t.Errorf("dropping programs widened %v", got)
	}
	// Clone is deep, and the canonical file round-trips.
	c := p.Clone()
	c.Packages["a"].Permissions.Programs[0] = "changed"
	if p.Packages["a"].Permissions.Programs[0] != "file" {
		t.Error("Clone shares the programs list")
	}
	data, err := Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"programs": [`) {
		t.Errorf("programs missing from the file:\n%s", data)
	}
	back, err := Load(data)
	if err != nil || !Equal(back, p) {
		t.Errorf("round trip: %v\n%s", err, data)
	}
}
