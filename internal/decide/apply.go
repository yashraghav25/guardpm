package decide

import (
	"github.com/yashraghav25/guardpm/internal/policy"
)

// Outcome of one package's scripts in a run.
type Outcome int

const (
	// NotRun: the run stopped before this package's scripts (or it's denied).
	NotRun Outcome = iota
	// Succeeded: every script exited 0 with no violation.
	Succeeded
	// Failed: a script failed, or tripped a rule (decoy, denied host, timeout).
	Failed
)

// Verdict is what a run means for one package (spec D5 table, right side).
type Verdict string

const (
	VerdictOK                  Verdict = "ok"
	VerdictPinned              Verdict = "pinned"   // new, passed with no permissions: auto-pinned
	VerdictRepinned            Verdict = "repinned" // changed, passed under old permissions: auto-pinned
	VerdictBlocked             Verdict = "blocked"  // approved, but failed
	VerdictNeedsNewPermissions Verdict = "needs-new-permissions"
	VerdictNeedsApproval       Verdict = "needs-approval"
	VerdictNotRun              Verdict = "not-run"
	VerdictDenied              Verdict = "denied-by-npm-policy"
)

// Result is a decision with its verdict.
type Result struct {
	Decision Decision
	Verdict  Verdict
}

// Applied is the policy after a run, and what changed.
type Applied struct {
	Policy  *policy.Policy
	Results []Result           // one per decision, in plan order
	Pinned  []policy.Installed // pins added (new and changed packages that passed)
	Pruned  []policy.Installed // pins removed because nothing installed matches them
}

// Changed reports whether the policy file would change.
func (a Applied) Changed() bool { return len(a.Pinned) > 0 || len(a.Pruned) > 0 }

// Apply turns a run's outcomes (by install path) into policy changes, on a
// copy of pol (spec D5):
//   - a new or changed package whose scripts all succeeded is pinned;
//   - nothing is pinned for a failure, and permissions are never touched;
//   - pins matching nothing installed are pruned, which only narrows; but a
//     name with a package that failed or didn't run keeps all its pins until
//     it's resolved.
func Apply(plan Plan, pol *policy.Policy, outcomes map[string]Outcome) Applied {
	next := pol.Clone()
	a := Applied{Policy: next}
	var installed []policy.Installed

	for _, d := range plan.Decisions {
		if !d.Unpinnable && d.Runs() {
			installed = append(installed, policy.Installed{Name: d.Package.Name, Pin: d.Pin()})
		}
		r := Result{Decision: d, Verdict: verdict(d, outcomes[d.Package.Path])}
		if (r.Verdict == VerdictPinned || r.Verdict == VerdictRepinned) && next.AddPin(d.Package.Name, d.Pin()) {
			a.Pinned = append(a.Pinned, policy.Installed{Name: d.Package.Name, Pin: d.Pin()})
		}
		a.Results = append(a.Results, r)
	}

	// Keep every pin of a name that isn't resolved yet (failed or didn't
	// run): if an upgrade is blocked, its old approval must survive so that
	// `guardpm approve` extends it rather than starting from nothing.
	for _, r := range a.Results {
		switch r.Verdict {
		case VerdictBlocked, VerdictNeedsNewPermissions, VerdictNeedsApproval, VerdictNotRun:
			if e, ok := pol.Packages[r.Decision.Package.Name]; ok {
				for _, pin := range e.Pins {
					installed = append(installed, policy.Installed{Name: r.Decision.Package.Name, Pin: pin})
				}
			}
		}
	}
	a.Pruned = next.Prune(installed)
	return a
}

func verdict(d Decision, o Outcome) Verdict {
	if d.Status == DeniedByNPM {
		return VerdictDenied
	}
	switch o {
	case NotRun:
		return VerdictNotRun
	case Failed:
		switch d.Status {
		case Approved:
			return VerdictBlocked
		case Changed:
			return VerdictNeedsNewPermissions
		default:
			return VerdictNeedsApproval
		}
	}
	// Succeeded.
	switch {
	case d.Status == Approved:
		return VerdictOK
	case d.Unpinnable:
		return VerdictOK // passed, but there's nothing to pin it by
	case d.Status == Changed:
		return VerdictRepinned
	default:
		return VerdictPinned
	}
}
