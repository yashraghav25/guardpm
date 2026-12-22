package run

import (
	"slices"
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/internal/decide"
	"github.com/yashraghav25/guardpm/internal/policy"
	"github.com/yashraghav25/guardpm/internal/runlog"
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
			want: OK, stdout: []string{"a@1.0.0 new none passed → pinned", "guardpm.policy.json updated: pinned a@1.0.0. Review and commit it.", "Done."},
			pins: map[string][]policy.Pin{"a": {pin("a", "1.0.0")}}, perms: map[string]policy.Permissions{"a": {}}},
		{name: "new, fails: needs approval, nothing pinned",
			pkgs: []pkgSpec{{name: "a", version: "1.0.0"}}, failed: []string{"a"}, npmExit: 1,
			want: Incomplete, stdout: []string{"a@1.0.0 new none FAILED → needs approval", "a@1.0.0 (new): its install scripts failed with no permissions.",
				"`guardpm approve a` grants permissions", "Once you've decided, run `guardpm ci` again.", "This install is incomplete"}},
		{name: "approved, passes: nothing to change",
			policy: approved("a", "1.0.0", net), pkgs: []pkgSpec{{name: "a", version: "1.0.0"}},
			want: OK, stdout: []string{"a@1.0.0 approved network: downloads.example passed", "guardpm.policy.json: unchanged.", "Done."}},
		{name: "approved, fails: blocked",
			policy: approved("a", "1.0.0", net), pkgs: []pkgSpec{{name: "a", version: "1.0.0"}}, failed: []string{"a"}, npmExit: 1,
			want: Incomplete, stdout: []string{"a@1.0.0 approved network: downloads.example FAILED → blocked",
				"a@1.0.0 (approved): its install scripts failed with the permissions you approved (network: downloads.example)."}},
		{name: "changed, passes: re-pinned under the old permissions, old pin pruned",
			policy: approved("a", "1.0.0", net), pkgs: []pkgSpec{{name: "a", version: "1.0.1"}},
			want: OK, stdout: []string{"a@1.0.1 changed from 1.0.0 network: downloads.example passed → re-pinned",
				"pinned a@1.0.1; removed pins no longer installed: a@1.0.0"},
			pins: map[string][]policy.Pin{"a": {pin("a", "1.0.1")}}, perms: map[string]policy.Permissions{"a": net}},
		{name: "changed, fails: needs new permissions, old approval kept",
			policy: approved("a", "1.0.0", policy.Permissions{}), pkgs: []pkgSpec{{name: "a", version: "1.0.1"}}, failed: []string{"a"}, npmExit: 1,
			want: Incomplete, stdout: []string{"a@1.0.1 changed from 1.0.0 none FAILED → needs new permissions",
				"a@1.0.1 (changed from 1.0.0): it failed with the permissions approved for 1.0.0 (none)."}},
		{name: "optional, fails: removed, the install goes on, still reported",
			pkgs: []pkgSpec{{name: "a", version: "1.0.0"}, {name: "opt", version: "1.0.0", optional: true}}, optFail: []string{"opt"},
			want: OK, removed: []string{"node_modules/opt"},
			stdout: []string{"Removed optional dependencies (their install scripts failed; npm ci removes them too): opt@1.0.0 (node_modules/opt).",
				"FAILED → needs approval (optional: removed)", "It's an optional dependency, so it was removed and the install went on",
				"1 of them failed in an optional dependency", "Done."},
			pins: map[string][]policy.Pin{"a": {pin("a", "1.0.0")}}},
		{name: "npm stopped part-way: what passed is pinned, the rest didn't run",
			pkgs:   []pkgSpec{{name: "a", version: "1.0.0"}, {name: "b", version: "1.0.0"}, {name: "c", version: "1.0.0"}},
			failed: []string{"b"}, notRun: []string{"c"}, npmExit: 1,
			want: Incomplete, stdout: []string{"b@1.0.0 new none FAILED → needs approval", "c@1.0.0 new none didn't run",
				"Not run, because the install stopped first: c@1.0.0.", "Completeness check: not done"},
			stderr: []string{"`npm rebuild` exited with 1"},
			pins:   map[string][]policy.Pin{"a": {pin("a", "1.0.0")}}},
		{name: "an optional package npm didn't install here: not expected, its pin kept",
			policy: approved("elsewhere", "1.0.0", net),
			pkgs:   []pkgSpec{{name: "a", version: "1.0.0"}, {name: "elsewhere", version: "1.0.0", optional: true, notInstalled: true}},
			want:   OK, stdout: []string{"Done."},
			pins: map[string][]policy.Pin{"a": {pin("a", "1.0.0")}, "elsewhere": {pin("elsewhere", "1.0.0")}}, perms: map[string]policy.Permissions{"elsewhere": net}},
		{name: "frozen: a new pin fails the install and nothing is written",
			pkgs: []pkgSpec{{name: "a", version: "1.0.0"}}, frozen: true,
			want: Incomplete, stdout: []string{"INCOMPLETE (exit 1). guardpm.policy.json would change under --frozen-policy.",
				"guardpm.policy.json would change (pinned a@1.0.0), but --frozen-policy left it untouched"}},
		{name: "frozen: nothing to change is fine",
			policy: approved("a", "1.0.0", net), pkgs: []pkgSpec{{name: "a", version: "1.0.0"}}, frozen: true,
			want: OK, stdout: []string{"Done."}},
		{name: "frozen: a stale pin fails it too",
			policy: approved("gone", "1.0.0", net), pkgs: []pkgSpec{{name: "a", version: "1.0.0"}}, frozen: true,
			want: Incomplete, stdout: []string{"would change (pinned a@1.0.0; removed pins no longer installed: gone@1.0.0)"}},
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
			mustContain(t, out, tt.stdout...)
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
	o, out, _ := f.run(t)
	if o != Incomplete || len(f.written) != 0 {
		t.Errorf("outcome %v, written %d", o, len(f.written))
	}
	mustContain(t, out, "Result: STOPPED (exit 1). Nothing about this run can be vouched for, so nothing was pinned.",
		"Stopped: script routing mismatch")
}

func TestGuessedApprovalIsMarkedAsOne(t *testing.T) {
	for _, tt := range []struct {
		name       string
		deniedHost bool
		want, not  string
	}{
		{"nothing refused", false, "but it's a guess. If you trust it: guardpm approve a --build-tools --exec-deps", "If you trust it and it needs that"},
		{"a refused host is known", true, "If you trust it and it needs that, approve it: guardpm approve a --net x.example", "guess"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newFake()
			f.project(nil, pkgSpec{name: "a", version: "1.0.0"})
			f.shimLog = func(es []runlog.Entry) []runlog.Entry {
				es[0].ExitCode, es[0].MayNeed = 1, []string{"--build-tools", "--exec-deps"}
				return es
			}
			if tt.deniedHost {
				f.denied("node_modules/a", "x.example")
			}
			_, out, _ := f.run(t)
			mustContain(t, out, tt.want)
			if strings.Contains(out, tt.not) {
				t.Errorf("says %q:\n%s", tt.not, out)
			}
		})
	}
}
