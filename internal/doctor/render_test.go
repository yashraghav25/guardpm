package doctor

import (
	"strings"
	"testing"
)

func TestRenderLayout(t *testing.T) {
	rep := Report{Results: []Result{
		{Name: "Platform", Status: OK, Detail: "linux/amd64"},
		{Name: "User namespaces", Status: Fail, Detail: "bwrap could not start a sandbox", Cause: "restricted", Fix: "run setup"},
		{Name: "Nested sandbox", Status: Skipped, Detail: `skipped: needs "User namespaces"`},
		{Name: "npm", Status: Warn, Detail: "npm 10.9.2", Fix: "use npm 11"},
	}}
	var b strings.Builder
	Render(&b, rep)

	want := `guardpm doctor

✅ Platform         linux/amd64
❌ User namespaces  bwrap could not start a sandbox
                    cause: restricted
                    fix:   run setup
➖ Nested sandbox   skipped: needs "User namespaces"
⚠️  npm              npm 10.9.2
                    fix:   use npm 11

1 problem found: guardpm can't run until it's fixed.
`
	if got := b.String(); got != want {
		t.Errorf("Render output mismatch.\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestRenderProblems(t *testing.T) {
	rep := Report{Results: []Result{
		{Name: "Platform", Status: OK, Detail: "linux/amd64"},
		{Name: "User namespaces", Status: Fail, Detail: "bwrap could not start", Cause: "restricted", Fix: "run setup"},
		{Name: "Nested sandbox", Status: Skipped, Detail: "skipped"},
		{Name: "Inner hardening", Status: Warn, Detail: "unavailable", Fix: "upgrade"},
	}}
	var b strings.Builder
	RenderProblems(&b, rep)
	want := `  ❌ User namespaces: bwrap could not start
      cause: restricted
      fix:   run setup
  ⚠️  Inner hardening: unavailable
      fix:   upgrade
`
	if got := b.String(); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestVerdict(t *testing.T) {
	tests := []struct {
		statuses []Status
		want     string
	}{
		{[]Status{OK, OK}, "All checks passed: guardpm can run here."},
		{[]Status{OK, Warn}, "guardpm can run, with 1 warning."},
		{[]Status{Warn, Warn, OK}, "guardpm can run, with 2 warnings."},
		{[]Status{Fail, Warn}, "1 problem found: guardpm can't run until it's fixed."},
		{[]Status{Fail, Fail, Skipped}, "2 problems found: guardpm can't run until they're fixed."},
	}
	for _, tt := range tests {
		var rep Report
		for _, s := range tt.statuses {
			rep.Results = append(rep.Results, Result{Status: s})
		}
		if got := verdict(rep); got != tt.want {
			t.Errorf("verdict(%v) = %q, want %q", tt.statuses, got, tt.want)
		}
	}
}
