//go:build linux

package landlock

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Restrict can't be undone, so each case runs in a child copy of this test
// binary (TestHelperProcess), which restricts itself as told and then
// becomes /bin/sh running the case's script.

const helperEnv = "GUARDPM_LANDLOCK_HELPER"

type helperSpec struct {
	Rules  Rules
	Script string
}

func TestHelperProcess(t *testing.T) {
	raw := os.Getenv(helperEnv)
	if raw == "" {
		t.Skip("helper process for the other tests")
	}
	var spec helperSpec
	if err := json.Unmarshal([]byte(raw), &spec); err != nil {
		os.Stderr.WriteString("bad spec: " + err.Error())
		os.Exit(90)
	}
	if _, err := Restrict(spec.Rules); err != nil {
		os.Stderr.WriteString("restrict: " + err.Error())
		os.Exit(91)
	}
	err := syscall.Exec("/bin/sh", []string{"sh", "-c", spec.Script}, []string{"PATH=/usr/bin:/bin", "LC_ALL=C"})
	os.Stderr.WriteString("exec: " + err.Error())
	os.Exit(92)
}

// restricted runs script under rules and returns its exit code and output.
func restricted(t *testing.T, rules Rules, script string) (int, string) {
	t.Helper()
	spec, _ := json.Marshal(helperSpec{Rules: rules, Script: script})
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
	cmd.Env = append(os.Environ(), helperEnv+"="+string(spec))
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return code, string(out)
}

func needLandlock(t *testing.T) int {
	t.Helper()
	abi, err := ABI()
	if err != nil {
		t.Skipf("Landlock isn't available here: %v", err)
	}
	return abi
}

func realpath(t *testing.T, p string) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// shOnly allows the shell and its loader: the smallest working rule set.
func shOnly(t *testing.T) []string {
	t.Helper()
	sh := realpath(t, "/bin/sh")
	out, err := exec.Command("readelf", "-l", sh).Output()
	loader := ""
	if err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if _, after, ok := strings.Cut(line, "program interpreter: "); ok {
				loader = realpath(t, strings.TrimSuffix(strings.TrimSpace(after), "]"))
			}
		}
	}
	if loader == "" {
		t.Skip("can't find /bin/sh's ELF loader (readelf missing?)")
	}
	return []string{sh, loader}
}

func TestExecRules(t *testing.T) {
	needLandlock(t)
	cat := realpath(t, "/usr/bin/cat")
	rules := Rules{Exec: append(shOnly(t), cat)}

	if code, out := restricted(t, rules, "cat /dev/null && echo cat-ok"); code != 0 || !strings.Contains(out, "cat-ok") {
		t.Errorf("an allowed program: exit %d, output %q", code, out)
	}
	if code, out := restricted(t, rules, "/usr/bin/ls /"); code == 0 || !strings.Contains(out, "Permission denied") {
		t.Errorf("a program not on the list: exit %d, output %q", code, out)
	}
	// A copy of an allowed binary is another file: not allowed (M2 P3a).
	dir := t.TempDir()
	copyOfCat := filepath.Join(dir, "mycat")
	data, _ := os.ReadFile(cat)
	os.WriteFile(copyOfCat, data, 0o755)
	if code, out := restricted(t, rules, copyOfCat+" /dev/null"); code == 0 || !strings.Contains(out, "Permission denied") {
		t.Errorf("a copied binary: exit %d, output %q", code, out)
	}
	// A directory rule allows everything beneath it.
	withDir := Rules{Exec: append(shOnly(t), dir)}
	if code, out := restricted(t, withDir, copyOfCat+" /dev/null && echo copy-ok"); code != 0 || !strings.Contains(out, "copy-ok") {
		t.Errorf("beneath an allowed folder: exit %d, output %q", code, out)
	}
	// A script runs only if the script itself may be executed; `sh script`
	// only needs sh (M2 P3f).
	script := filepath.Join(dir, "s.sh")
	os.WriteFile(script, []byte("#!/bin/sh\necho script-ran\n"), 0o755)
	if code, _ := restricted(t, rules, script); code == 0 {
		t.Error("a script outside the allowlist ran directly")
	}
	if code, out := restricted(t, rules, "sh "+script); code != 0 || !strings.Contains(out, "script-ran") {
		t.Errorf("sh script: exit %d, output %q", code, out)
	}
	// Without its loader nothing dynamic starts, not even the shell (M2 P3b).
	if code, _ := restricted(t, Rules{Exec: shOnly(t)[:1]}, "true"); code == 0 {
		t.Error("the shell started without its ELF loader on the list")
	}
}

func TestWriteRules(t *testing.T) {
	if abi := needLandlock(t); abi < MinWriteABI {
		t.Skipf("Landlock ABI %d has no write rules here", abi)
	}
	own, other := t.TempDir(), t.TempDir()
	rules := Rules{Exec: shOnly(t), Write: []string{own, "/dev/null"}}
	script := `
echo a > "$OWN/file" && echo own-ok
mkdir "$OWN/d1" "$OWN/d2" && echo x > "$OWN/d1/f" && mv "$OWN/d1/f" "$OWN/d2/f" 2>/dev/null; [ -f "$OWN/d2/f" ] && echo rename-ok
echo b > /dev/null && echo devnull-ok
(echo c > "$OTHER/file") 2>/dev/null && echo other-WRITTEN
`
	script = strings.NewReplacer("$OWN", own, "$OTHER", other).Replace(script)
	// mv isn't on the exec list; the shell's own redirection is enough for
	// the rest, and mv's refusal must not be mistaken for a write rule.
	rules.Exec = append(rules.Exec, realpath(t, "/usr/bin/mv"), realpath(t, "/usr/bin/mkdir"))
	code, out := restricted(t, rules, script)
	for _, want := range []string{"own-ok", "rename-ok", "devnull-ok"} {
		if !strings.Contains(out, want) {
			t.Errorf("%s missing (exit %d):\n%s", want, code, out)
		}
	}
	if strings.Contains(out, "other-WRITTEN") {
		t.Error("a write outside the write rules succeeded")
	}
	if _, err := os.Stat(filepath.Join(other, "file")); !os.IsNotExist(err) {
		t.Error("the file outside the write rules exists")
	}
}

// /dev/null must be on the list when writes are restricted (M2 P3e).
func TestWriteRulesWithoutDevNull(t *testing.T) {
	if abi := needLandlock(t); abi < MinWriteABI {
		t.Skipf("Landlock ABI %d has no write rules here", abi)
	}
	code, out := restricted(t, Rules{Exec: shOnly(t), Write: []string{t.TempDir()}}, "echo x > /dev/null && echo devnull-ok")
	if code == 0 || strings.Contains(out, "devnull-ok") {
		t.Errorf("without a /dev/null rule: exit %d, output %q", code, out)
	}
}

// Fail closed: nothing runs if the rules can't all be set up.
func TestRestrictFailsClosed(t *testing.T) {
	needLandlock(t)
	if code, out := restricted(t, Rules{}, "echo ran"); code != 91 || strings.Contains(out, "ran\n") {
		t.Errorf("no rules: exit %d, output %q", code, out)
	}
	if code, out := restricted(t, Rules{Exec: append(shOnly(t), "/no/such/file")}, "echo ran"); code != 91 || !strings.Contains(out, "/no/such/file") {
		t.Errorf("a missing path: exit %d, output %q", code, out)
	}
	if code, _ := restricted(t, Rules{Exec: shOnly(t), Write: []string{"/no/such/dir"}}, "echo ran"); code != 91 {
		if abi, _ := ABI(); abi >= MinWriteABI {
			t.Errorf("a missing write path: exit %d", code)
		}
	}
}

// The restriction is inherited and can't be lifted: a child that restricts
// itself again only narrows further, and nothing it runs escapes.
func TestRestrictionIsInherited(t *testing.T) {
	needLandlock(t)
	rules := Rules{Exec: append(shOnly(t), realpath(t, "/usr/bin/env"))}
	if code, out := restricted(t, rules, "env /usr/bin/ls /"); code == 0 || !strings.Contains(out, "Permission denied") {
		t.Errorf("a program started by an allowed one: exit %d, output %q", code, out)
	}
}
