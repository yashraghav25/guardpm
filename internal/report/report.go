// Package report is guardpm ci's report (spec D12, milestone M25): a run's
// results as one value, rendered as text for people and written as
// versioned JSON for machines. The run fills it in; nothing here decides
// anything.
package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// SchemaVersion is the JSON report's version. It changes only when a field
// is removed or changes meaning; new fields don't change it.
const SchemaVersion = 1

// Result is how the run ended, as the exit code says it (D12).
type Result string

const (
	OK          Result = "ok"          // exit 0
	Blocked     Result = "blocked"     // exit 1: something needs attention
	Interrupted Result = "interrupted" // exit 128+signal: stopped by Ctrl-C or SIGTERM (M27)
	Error       Result = "error"       // exit 2: guardpm couldn't do its job
)

// Report is everything a run tells its user.
type Report struct {
	SchemaVersion int    `json:"schemaVersion"`
	Guardpm       string `json:"guardpmVersion"`
	Command       string `json:"command"`
	Result        Result `json:"result"`
	ExitCode      int    `json:"exitCode"`
	// Error is why guardpm couldn't do its job (exit 2). The rest may be
	// incomplete.
	Error string `json:"error,omitempty"`
	// Stopped says why no package's result can be trusted (nothing was
	// pinned): a hard block outside any package, a watcher failure, the
	// time limit, or a routing mismatch.
	Stopped *Stop `json:"stopped,omitempty"`

	Totals                Totals       `json:"totals"`
	Packages              []Package    `json:"packages"`
	Warnings              []Notice     `json:"warnings"`
	Notes                 []Notice     `json:"notes"`
	Completeness          Completeness `json:"completeness"`
	OptionalRemoved       []string     `json:"optionalRemoved"`
	SkippedByAllowScripts []string     `json:"skippedByAllowScripts"`
	RootScripts           RootScripts  `json:"rootScripts"`
	Policy                Policy       `json:"policy"`
}

// New starts a report.
func New(guardpm, command string) *Report {
	return &Report{
		SchemaVersion: SchemaVersion, Guardpm: guardpm, Command: command,
		Packages: []Package{}, Warnings: []Notice{}, Notes: []Notice{},
		OptionalRemoved: []string{}, SkippedByAllowScripts: []string{},
		RootScripts: RootScripts{State: RootNone, Scripts: []string{}},
		Policy:      Policy{State: PolicyUnchanged, Pinned: []string{}, Pruned: []string{}},
	}
}

// Stop is a reason the whole run stopped.
type Stop struct {
	Reason  string   `json:"reason"`
	Details []string `json:"details,omitempty"`
	Advice  string   `json:"advice"`
}

// Totals are the run's counts (D12).
type Totals struct {
	Installed            int `json:"installed"`
	WithScripts          int `json:"withScripts"`
	Approved             int `json:"approved"`
	Changed              int `json:"changed"`
	New                  int `json:"new"`
	DeniedByAllowScripts int `json:"deniedByAllowScripts"`
	// NeedAttention: packages that failed or tripped a rule (see Verdict).
	NeedAttention int `json:"needAttention"`
}

// Verdict is what the run means for a package (decide's verdicts, plus
// violation for a hard block).
type Verdict string

const (
	VerdictOK                  Verdict = "ok"       // approved, passed
	VerdictPinned              Verdict = "pinned"   // new, passed: pinned automatically
	VerdictRepinned            Verdict = "repinned" // changed, passed with its approved permissions
	VerdictBlocked             Verdict = "blocked"  // approved, but failed
	VerdictNeedsApproval       Verdict = "needs-approval"
	VerdictNeedsNewPermissions Verdict = "needs-new-permissions"
	VerdictViolation           Verdict = "violation" // a hard block (D10): no permission allows it
	VerdictNotRun              Verdict = "not-run"   // the run stopped first
)

// NeedsAttention: the user has something to decide about this package.
func (v Verdict) NeedsAttention() bool {
	switch v {
	case VerdictBlocked, VerdictNeedsApproval, VerdictNeedsNewPermissions, VerdictViolation:
		return true
	}
	return false
}

// Package is one scripted package that npm was to run.
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Path    string `json:"path"`
	// Status is the policy's: approved, changed or new (D5).
	Status           string      `json:"status"`
	ApprovedVersions []string    `json:"approvedVersions,omitempty"` // for changed
	Optional         bool        `json:"optional,omitempty"`
	Permissions      Permissions `json:"permissions"` // effective, as it ran
	Events           []string    `json:"events"`
	Verdict          Verdict     `json:"verdict"`
	// Removed: optional, its script failed, removed as npm ci would (D17).
	Removed bool `json:"removed,omitempty"`
	// DurationMs is its scripts' total run time; Timed says it's known (a
	// script killed with the sandbox has none).
	DurationMs int64 `json:"durationMs"`
	Timed      bool  `json:"timed"`
	TimedOut   bool  `json:"timedOut,omitempty"`

	// What it tried that its permissions didn't allow.
	HardBlocks     []string `json:"hardBlocks,omitempty"` // phrases: "read the decoy credentials ~/.aws/credentials"
	TriedToExecute []string `json:"triedToExecute,omitempty"`
	Forbidden      []string `json:"forbiddenPrograms,omitempty"` // of those, the ones no grant allows
	DeniedHosts    []string `json:"deniedHosts,omitempty"`
	// Refused is what guardpm's watcher saw it try and fail to do, whatever
	// its output says: "run /usr/bin/curl", "write to ~/.bashrc".
	Refused        []string `json:"refused,omitempty"`
	DecoyFilesRead []string `json:"decoyFilesRead,omitempty"` // hard blocks
	// TriedToWriteHome is where it tried to write in its home folder, which
	// is a read-only decoy: "~/.cache".
	TriedToWriteHome string `json:"triedToWriteHome,omitempty"`
	// Approve is a `guardpm approve` that would grant what it tried, when
	// some grant would.
	Approve string `json:"approve,omitempty"`
	// ApproveIsGuess: the script failed without showing what it was refused,
	// so Approve is what a package like it usually needs.
	ApproveIsGuess bool `json:"approveIsGuess,omitempty"`
	// Output is the end of its scripts' output (at most 30 lines), for the
	// packages that need attention.
	Output []string `json:"output,omitempty"`
}

// Label is name@version.
func (p Package) Label() string { return p.Name + "@" + p.Version }

// Permissions are a package's effective permissions (D5).
type Permissions struct {
	Network      []string `json:"network"`
	BuildTools   bool     `json:"buildTools"`
	Env          []string `json:"env"`
	ExecOwnFiles bool     `json:"execOwnFiles"`
	ExecDeps     bool     `json:"execDependencies"`
	Programs     []string `json:"programs"`
}

// String is how the report shows them.
func (p Permissions) String() string {
	var parts []string
	if len(p.Network) > 0 {
		parts = append(parts, "network: "+strings.Join(p.Network, ", "))
	}
	if p.BuildTools {
		parts = append(parts, "buildTools")
	}
	if len(p.Env) > 0 {
		parts = append(parts, "env: "+strings.Join(p.Env, ", "))
	}
	if p.ExecOwnFiles {
		parts = append(parts, "execOwnFiles")
	}
	if p.ExecDeps {
		parts = append(parts, "execDependencies")
	}
	if len(p.Programs) > 0 {
		parts = append(parts, "programs: "+strings.Join(p.Programs, ", "))
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "; ")
}

// Notice is a warning or a note, about a package ("" for none).
type Notice struct {
	Package string `json:"package,omitempty"`
	Message string `json:"message"`
}

// Completeness is the completeness check (D11).
type Completeness struct {
	// Checked: npm finished, so every expected script was checked for.
	// When npm stopped early, only the log's own consistency was.
	Checked        bool     `json:"checked"`
	Passed         bool     `json:"passed"`
	Scripts        int      `json:"scripts"`  // went through the shim
	Packages       int      `json:"packages"` // expected to run
	Denied         int      `json:"deniedByAllowScripts"`
	Deferred       int      `json:"deferredRoot"`
	OptionalFailed int      `json:"optionalFailed"`
	Problems       []string `json:"problems,omitempty"`
}

// Root script states.
const (
	RootNone   = "none"    // the project has none
	RootRan    = "ran"     // all ran, outside the sandbox
	RootNotRun = "not-run" // the dependencies didn't all pass
	RootFailed = "failed"  // one failed; the rest didn't run
)

// RootScripts are the project's own scripts (D3, phase 5). They run outside
// the sandbox.
type RootScripts struct {
	Scripts []string `json:"scripts"`
	State   string   `json:"state"`
	Failed  []string `json:"failed,omitempty"`
	NotRun  []string `json:"notRun,omitempty"`
}

// Policy states.
const (
	PolicyUnchanged   = "unchanged"
	PolicyUpdated     = "updated"
	PolicyWouldChange = "would-change" // --frozen-policy
)

// Policy is what happened to guardpm.policy.json.
type Policy struct {
	File   string   `json:"file"`
	State  string   `json:"state"`
	Pinned []string `json:"pinned"`
	Pruned []string `json:"pruned"`
}

// WriteJSON writes r to path atomically, so a reader never sees half a
// report.
func WriteJSON(path string, r *Report) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".guardpm-report-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return nil
}
