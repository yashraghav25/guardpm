package apparmor

import (
	"strings"
	"testing"
)

// The profile's rules were tested in CI (M3 run 2). These checks catch an
// accidental edit that would silently change what setup installs.
func TestProfileShape(t *testing.T) {
	if n := strings.Count(Profile, AttachmentLine); n != 1 {
		t.Fatalf("attachment line %q appears %d times, want exactly 1", AttachmentLine, n)
	}
	if !strings.Contains(AttachmentLine, " "+TestedBwrapPath+" ") {
		t.Errorf("attachment line doesn't name %s", TestedBwrapPath)
	}
	var rules []string
	for _, line := range strings.Split(Profile, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rules = append(rules, line)
	}
	want := []string{
		"abi <abi/4.0>,",
		"include <tunables/global>",
		AttachmentLine,
		"userns,",
		"include if exists <local/guardpm-bwrap>",
		"}",
	}
	if strings.Join(rules, "\n") != strings.Join(want, "\n") {
		t.Errorf("profile rules changed.\n--- got ---\n%s\n--- want ---\n%s", strings.Join(rules, "\n"), strings.Join(want, "\n"))
	}
}
