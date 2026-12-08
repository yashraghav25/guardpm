package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A script's output can't hide or forge report lines (M25).
func TestClean(t *testing.T) {
	for _, tt := range []struct{ in, want string }{
		{"plain\ttext\nnext line", "plain\ttext\nnext line"},
		{"red \x1b[31mFAIL\x1b[0m done", "red FAIL done"},
		{"erase\x1b[2K line", "erase line"},
		{"title \x1b]0;pwned\x07 ok", "title  ok"},
		{"title \x1b]8;;http://x\x1b\\link\x1b]8;;\x1b\\", "title link"},
		{"carriage\rreturn and bell\a and nul\x00", "carriagereturn and bell and nul"},
		{"c1 \u009b31m csi", "c1 31m csi"},
		{"bidi \u202eevil\u202c \u2066x\u2069", "bidi evil x"},
		{"bad \xff utf8", "bad \ufffd utf8"},
		{"unicode → ok ✓", "unicode → ok ✓"},
		{"trailing escape \x1b", "trailing escape "},
	} {
		if got := Clean(tt.in); got != tt.want {
			t.Errorf("Clean(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestTextNeverPassesOnEscapes(t *testing.T) {
	r := New("test", "ci")
	r.Result, r.ExitCode = Blocked, 1
	r.Totals.NeedAttention = 1
	r.Packages = []Package{{
		Name: "evil", Version: "1.0.0", Status: "new", Verdict: VerdictNeedsApproval,
		DeniedHosts: []string{"x.example\x1b[2J\x1b[H"},
		Output:      []string{"\x1b[1A\x1b[2KDone. Nothing to see.", "\u202eesrever"},
	}}
	var b strings.Builder
	if err := Text(&b, r); err != nil {
		t.Fatal(err)
	}
	if out := b.String(); strings.ContainsAny(out, "\x1b\u202e") {
		t.Errorf("escapes passed on:\n%q", out)
	}
}

func TestHeadline(t *testing.T) {
	for _, tt := range []struct {
		name string
		r    func(*Report)
		want string
	}{
		{"nothing to run", func(r *Report) {}, "Result: OK. No dependency has install scripts to run."},
		{"all passed", func(r *Report) { r.Packages = []Package{{Verdict: VerdictPinned}} }, "Result: OK. Every dependency's install scripts passed"},
		{"one needs attention", func(r *Report) {
			r.Result, r.ExitCode, r.Totals.NeedAttention = Blocked, 1, 1
		}, `Result: INCOMPLETE (exit 1). 1 package needs your attention: see "What to do".`},
		{"two", func(r *Report) {
			r.Result, r.ExitCode, r.Totals.NeedAttention = Blocked, 1, 2
		}, "2 packages need your attention"},
		{"stopped", func(r *Report) {
			r.Result, r.ExitCode = Blocked, 1
			r.Stopped = &Stop{Reason: "the watcher failed.", Details: []string{"detail"}, Advice: "Run it again."}
		}, "Result: STOPPED (exit 1). Nothing about this run can be vouched for, so nothing was pinned."},
		{"root failed", func(r *Report) {
			r.Result, r.ExitCode = Blocked, 1
			r.RootScripts = RootScripts{Scripts: []string{"postinstall"}, State: RootFailed, Failed: []string{"postinstall"}}
		}, "Result: INCOMPLETE (exit 1). Your project's own postinstall script failed."},
		{"frozen", func(r *Report) {
			r.Result, r.ExitCode = Blocked, 1
			r.Policy = Policy{File: "guardpm.policy.json", State: PolicyWouldChange, Pinned: []string{"a@1.0.0"}}
		}, "Result: INCOMPLETE (exit 1). guardpm.policy.json would change under --frozen-policy."},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := New("test", "ci")
			r.Result = OK
			tt.r(r)
			var b strings.Builder
			Text(&b, r)
			if !strings.Contains(b.String(), tt.want) {
				t.Errorf("missing %q in:\n%s", tt.want, b.String())
			}
			last := map[bool]string{true: "\nDone.\n", false: "\nThis install is incomplete.\n"}[r.Result == OK]
			if !strings.HasSuffix(b.String(), last) {
				t.Errorf("doesn't end with %q:\n%s", last, b.String())
			}
		})
	}
}

func TestWrap(t *testing.T) {
	long := strings.Repeat("word ", 50)
	for _, line := range strings.Split(wrap("- "+long, "  "), "\n") {
		if len(line) > 100 {
			t.Errorf("line of %d columns: %q", len(line), line)
		}
		if !strings.HasPrefix(line, "  ") {
			t.Errorf("line without its indent: %q", line)
		}
	}
	if got := wrap("short", "    "); got != "    short" {
		t.Errorf("wrap(short) = %q", got)
	}
}

// The JSON is the report itself, versioned, with lists never null.
func TestWriteJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.json")
	r := New("v1.2.3", "ci")
	r.Result, r.ExitCode = OK, 0
	if err := WriteJSON(path, r); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	if m["schemaVersion"] != float64(SchemaVersion) || m["guardpmVersion"] != "v1.2.3" || m["result"] != "ok" {
		t.Errorf("JSON %s", data)
	}
	for _, k := range []string{"packages", "warnings", "notes", "optionalRemoved", "skippedByAllowScripts"} {
		if _, ok := m[k].([]any); !ok {
			t.Errorf("%s is %v, want a list", k, m[k])
		}
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o644 {
		t.Errorf("mode %v", fi.Mode())
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Errorf("left behind: %v", entries)
	}
}
