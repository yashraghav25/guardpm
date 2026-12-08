package run

import (
	"slices"
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/internal/decide"
	"github.com/yashraghav25/guardpm/internal/policy"
	"github.com/yashraghav25/guardpm/internal/sandbox"
)

// Milestone M15: the D5 status lifecycle, through the whole pipeline. Every
// written policy is also checked against the committed one by the fake's
// run helper (policy.Widens): the review focus holds in every scenario.
func TestPolicyOutcomes(t *testing.T) {
	net := policy.Permissions{Network: []string{"downloads.example"}}
	pin := func(name, version string) policy.Pin {
		return policy.Pin{Version: version, Integrity: sri(name + "@" + version)}
	}
	tests := []struct {
		name    string
		policy  *policy.Policy
		pkgs    []pkgSpec
		failed  []string // scripts that exit 1
		optFail []string // optional packages whose script fails (the shim exits 0)
		notRun  []string // packages npm never got to
		npmExit int
		frozen  bool
		want    Outcome
		stdout  []string
		stderr  []string
		pins    map[string][]policy.Pin // the written policy's pins; nil: nothing written
		perms   map[string]policy.Permissions
		removed []string
	}{
		{name: "new, passes: pinned with no permissions",
			pkgs: []pkgSpec{{name: "a", version: "1.0.0"}},
			want: OK, stdout: []string{"a@1.0.0", "new; passed with no permissions → pinned automatically", "guardpm.policy.json updated: pinned a@1.0.0. Review and commit it.", "Done."},
			pins: map[string][]policy.Pin{"a": {pin("a", "1.0.0")}}, perms: map[string]policy.Permissions{"a": {}}},
		{name: "new, fails: needs approval, nothing pinned",
			pkgs: []pkgSpec{{name: "a", version: "1.0.0"}}, failed: []string{"a"}, npmExit: 1,
			want: Incomplete, stdout: []string{"new; its install scripts failed with no permissions → needs approval", "guardpm approve <name>", "This install is incomplete"}},
		{name: "approved, passes: nothing to change",
			policy: approved("a", "1.0.0", net), pkgs: []pkgSpec{{name: "a", version: "1.0.0"}},
			want: OK, stdout: []string{"Done."}},
		{name: "approved, fails: blocked",
			policy: approved("a", "1.0.0", net), pkgs: []pkgSpec{{name: "a", version: "1.0.0"}}, failed: []string{"a"}, npmExit: 1,
			want: Incomplete, stdout: []string{"approved; its install scripts failed → blocked"}},
		{name: "changed, passes: re-pinned under the old permissions, old pin pruned",
			policy: approved("a", "1.0.0", net), pkgs: []pkgSpec{{name: "a", version: "1.0.1"}},
			want: OK, stdout: []string{"changed from 1.0.0; passed with a's current permissions (network: downloads.example) → re-pinned automatically",
				"pinned a@1.0.1; removed pins no longer installed: a@1.0.0"},
			pins: map[string][]policy.Pin{"a": {pin("a", "1.0.1")}}, perms: map[string]policy.Permissions{"a": net}},
		{name: "changed, fails: needs new permissions, old approval kept",
			policy: approved("a", "1.0.0", policy.Permissions{}), pkgs: []pkgSpec{{name: "a", version: "1.0.1"}}, failed: []string{"a"}, npmExit: 1,
			want: Incomplete, stdout: []string{"changed from 1.0.0; failed with a's current permissions (none) → needs new permissions"}},
		{name: "optional, fails: removed, the install goes on, still reported",
			pkgs: []pkgSpec{{name: "a", version: "1.0.0"}, {name: "opt", version: "1.0.0", optional: true}}, optFail: []string{"opt"},
			want: OK, removed: []string{"node_modules/opt"},
			stdout: []string{"removed the optional dependency opt@1.0.0 (node_modules/opt)", "→ needs approval; it's optional, so it was removed and the install goes on",
				"1 of optional dependencies failed (D17)", "Done."},
			pins: map[string][]policy.Pin{"a": {pin("a", "1.0.0")}}},
		{name: "npm stopped part-way: what passed is pinned, the rest didn't run",
			pkgs:   []pkgSpec{{name: "a", version: "1.0.0"}, {name: "b", version: "1.0.0"}, {name: "c", version: "1.0.0"}},
			failed: []string{"b"}, notRun: []string{"c"}, npmExit: 1,
			want: Incomplete, stdout: []string{"needs approval", "c@1.0.0", "its install scripts didn't run or didn't finish (the install stopped first)", "stopped part-way"},
			stderr: []string{"`npm rebuild` exited with 1"},
			pins:   map[string][]policy.Pin{"a": {pin("a", "1.0.0")}}},
		{name: "an optional package npm didn't install here: not expected, its pin kept",
			policy: approved("elsewhere", "1.0.0", net),
			pkgs:   []pkgSpec{{name: "a", version: "1.0.0"}, {name: "elsewhere", version: "1.0.0", optional: true, notInstalled: true}},
			want:   OK, stdout: []string{"Done."},
			pins: map[string][]policy.Pin{"a": {pin("a", "1.0.0")}, "elsewhere": {pin("elsewhere", "1.0.0")}}, perms: map[string]policy.Permissions{"elsewhere": net}},
		{name: "frozen: a new pin fails the install and nothing is written",
			pkgs: []pkgSpec{{name: "a", version: "1.0.0"}}, frozen: true,
			want: Incomplete, stderr: []string{"--frozen-policy: guardpm.policy.json would change (pinned a@1.0.0), so it was left untouched"}},
		{name: "frozen: nothing to change is fine",
			policy: approved("a", "1.0.0", net), pkgs: []pkgSpec{{name: "a", version: "1.0.0"}}, frozen: true,
			want: OK, stdout: []string{"Done."}},
		{name: "frozen: a stale pin fails it too",
			policy: approved("gone", "1.0.0", net), pkgs: []pkgSpec{{name: "a", version: "1.0.0"}}, frozen: true,
			want: Incomplete, stderr: []string{"would change (pinned a@1.0.0; removed pins no longer installed: gone@1.0.0)"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFake()
			f.project(tt.policy, tt.pkgs...)
			f.shimLog = failing(tt.failed, tt.optFail, tt.notRun)
			f.outerResult = sandbox.Result{ExitCode: tt.npmExit}
			f.frozen = tt.frozen
			o, out, errOut := f.run(t)
			if o != tt.want {
				t.Errorf("outcome %v, want %v", o, tt.want)
			}
			for _, s := range tt.stdout {
				if !strings.Contains(out, s) {
					t.Errorf("stdout doesn't contain %q:\n%s", s, out)
				}
			}
			for _, s := range tt.stderr {
				if !strings.Contains(errOut, s) {
					t.Errorf("stderr doesn't contain %q:\n%s", s, errOut)
				}
			}
			if tt.want != OK && strings.Contains(out, "Done.") {
				t.Errorf("a failed install says Done:\n%s", out)
			}
			if !slices.Equal(f.removed, tt.removed) {
				t.Errorf("removed %v, want %v", f.removed, tt.removed)
			}
			if tt.pins == nil {
				if len(f.written) != 0 {
					t.Errorf("policy written: %s", f.written[0])
				}
				return
			}
			if len(f.written) != 1 {
				t.Fatalf("policy written %d times, want once", len(f.written))
			}
			w := f.written[0]
			if len(w.Packages) != len(tt.pins) {
				t.Errorf("policy names: %s", w)
			}
			for name, pins := range tt.pins {
				e := w.Packages[name]
				if e == nil || !slices.Equal(e.Pins, pins) {
					t.Errorf("%s pins = %+v, want %+v", name, e, pins)
					continue
				}
				if want := tt.perms[name]; decide.FormatPermissions(e.Permissions) != decide.FormatPermissions(want) {
					t.Errorf("%s permissions = %s, want %s", name, decide.FormatPermissions(e.Permissions), decide.FormatPermissions(want))
				}
			}
		})
	}
}

// With nothing to run, pins of packages that are gone are still pruned.
func TestNothingToRunStillPrunes(t *testing.T) {
	f := newFake()
	f.project(approved("gone", "1.0.0", policy.Permissions{}))
	o, out, _ := f.run(t)
	if o != OK || len(f.written) != 1 || len(f.written[0].Packages) != 0 || !strings.Contains(out, "removed pins no longer installed: gone@1.0.0") {
		t.Errorf("outcome %v, written %v, output:\n%s", o, f.written, out)
	}
}

// A run whose log can't be trusted changes nothing in the policy.
func TestNoPolicyChangesFromAnUntrustedLog(t *testing.T) {
	f := newFake()
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"}, pkgSpec{name: "b", version: "1.0.0"})
	f.shimLog = failing(nil, nil, []string{"b"}) // b never reached the shim, but npm says all is well
	o, _, errOut := f.run(t)
	if o != Incomplete || !strings.Contains(errOut, "script routing mismatch") || len(f.written) != 0 {
		t.Errorf("outcome %v, written %d, stderr:\n%s", o, len(f.written), errOut)
	}
}
