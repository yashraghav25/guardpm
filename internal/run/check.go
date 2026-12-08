package run

import (
	"fmt"
	"strings"

	"github.com/yashraghav25/guardpm/internal/decide"
	"github.com/yashraghav25/guardpm/internal/lockfile"
	"github.com/yashraghav25/guardpm/internal/runlog"
)

// routing is the result of the completeness check (spec D11, M14).
type routing struct {
	Packages       int // packages expected to run
	Ran            int // scripts that ran through the shim
	Denied         int // calls skipped because allowScripts denies them
	Deferred       int // the project's own scripts, left for later
	OptionalFailed int // optional packages' scripts that failed (D17)
	Problems       []string
}

// runs reports whether guardpm expects npm to run p's install scripts:
// scripted, not denied by allowScripts (D16), and installed. An optional
// package npm didn't install (built for another OS, say) has nothing to run.
func runs(p lockfile.Package) bool {
	return p.Scripted && !p.DeniedByNPM && !(p.Stale && p.Optional)
}

// checkRouting compares the shim's run log with the inventory, after the
// outer sandbox is gone and npm has succeeded:
//   - every package expected to run has a "ran" entry for every install
//     event the inventory knows of, and at least one if it knows of none
//     (the lockfile says it has scripts, but its package.json shows none);
//   - every entry is for an inventory package, or a deferred script of the
//     project itself, and agrees with what the shim should have done.
//
// It never passes vacuously: with nothing expected to run, there's nothing
// to vouch for, and that's a problem too (the caller only checks after
// starting the sandbox for something).
func checkRouting(inv lockfile.Inventory, entries []runlog.Entry) routing {
	var r routing
	problem := func(format string, a ...any) { r.Problems = append(r.Problems, fmt.Sprintf(format, a...)) }

	scripted := map[string]lockfile.Package{}
	for _, p := range inv.Scripted() {
		scripted[p.Path] = p
	}
	ran := map[string]map[string]bool{} // path → events that ran
	for _, e := range entries {
		if e.Path == "" {
			if e.Action != runlog.DeferredRoot {
				problem("the shim recorded %q for your project's own %s script; it must be deferred", e.Action, e.Event)
			}
			r.Deferred++
			continue
		}
		if e.Action == runlog.Refused {
			problem("the shim refused a %s script in %s: %s", e.Event, e.Path, e.Reason)
			continue
		}
		p, ok := scripted[e.Path]
		if !ok {
			problem("the shim recorded a %s script in %s, which isn't a package with install scripts in the inventory", e.Event, e.Path)
			continue
		}
		switch e.Action {
		case runlog.DeniedByNPM:
			if !p.DeniedByNPM {
				problem("%s: the shim skipped its %s script as denied by allowScripts, but it isn't", label(p), e.Event)
			}
			r.Denied++
			continue
		case runlog.Ran:
			r.Ran++
		case runlog.OptionalFailed:
			if !p.Optional {
				problem("%s: the shim recorded its %s script as an optional failure, but it isn't optional", label(p), e.Event)
			}
			r.OptionalFailed++
		default:
			problem("%s: the shim recorded %q for its %s script", label(p), e.Action, e.Event)
			continue
		}
		// Ran or OptionalFailed: the script went through the shim.
		if p.DeniedByNPM {
			problem("%s: its %s script ran, but allowScripts denies it", label(p), e.Event)
		}
		if ran[e.Path] == nil {
			ran[e.Path] = map[string]bool{}
		}
		ran[e.Path][e.Event] = true
	}

	for _, p := range inv.Scripted() {
		if !runs(p) {
			continue
		}
		r.Packages++
		events := expectedEvents(p)
		if len(events) == 0 {
			if len(ran[p.Path]) == 0 {
				problem("%s: the lockfile says it has install scripts, but none reached guardpm's shim", label(p))
			}
			continue
		}
		for _, ev := range events {
			if !ran[p.Path][ev] {
				problem("%s: its %s script never reached guardpm's shim", label(p), ev)
			}
		}
	}
	if r.Packages == 0 {
		problem("no package was expected to run, so the run log can't vouch for anything")
	}
	return r
}

// expectedEvents are the npm lifecycle events p's scripts run under, as the
// shim sees them: npm's implicit "install (node-gyp rebuild)" is "install".
// Empty when the inventory knows of none (see checkRouting).
func expectedEvents(p lockfile.Package) []string {
	var out []string
	for _, ev := range p.Events {
		ev, _, _ = strings.Cut(ev, " ")
		out = append(out, ev)
	}
	return out
}

// outcomes turns the run log into each package's result for decide.Apply
// (spec D5), keyed by install path:
//   - Failed if any of its scripts failed or was stopped, including an
//     optional package's failure (D17: it's removed, and still reported as
//     needing approval or new permissions);
//   - Failed, too, if the proxy refused it a connection (contacted, from
//     the proxy's own log): that trips a rule even when the script ignored
//     the error and exited 0 (spec D5, D8; benchmark A9: a changed package
//     that quietly tries a new host needs new permissions, it isn't
//     re-pinned). Being optional never softens it: such a package isn't
//     removed, and the install fails;
//   - Failed if it had a hard block (hard: a decoy credential read, seen by
//     the watcher, M22, or a decoy value on the wire, seen by the proxy,
//     M23; D10), even if its script was killed before the shim could log
//     anything, or exited 0 before the kill;
//   - Succeeded only if every expected script ran and exited 0;
//   - NotRun otherwise (npm stopped first, or it was never expected to run).
//
// It also returns the optional packages to remove, as npm ci would.
func outcomes(inv lockfile.Inventory, entries []runlog.Entry, contacted, hard map[string][]string) (map[string]decide.Outcome, []lockfile.Package) {
	type seen struct {
		ok             map[string]bool // events that ran and exited 0
		failed, optOut bool
	}
	byPath := map[string]*seen{}
	for _, e := range entries {
		s := byPath[e.Path]
		if s == nil {
			s = &seen{ok: map[string]bool{}}
			byPath[e.Path] = s
		}
		switch e.Action {
		case runlog.Ran:
			if e.ExitCode == 0 && !e.TimedOut {
				s.ok[e.Event] = true
			} else {
				s.failed = true
			}
		case runlog.OptionalFailed:
			s.failed, s.optOut = true, true
		case runlog.Refused:
			s.failed = true
		}
	}

	out := map[string]decide.Outcome{}
	var remove []lockfile.Package
	for _, p := range inv.Scripted() {
		if !runs(p) {
			continue // NotRun (the zero value)
		}
		s := byPath[p.Path]
		switch {
		case len(contacted[p.Path]) > 0, len(hard[p.Path]) > 0:
			out[p.Path] = decide.Failed // a violation, whatever the exit code
		case s == nil:
			out[p.Path] = decide.NotRun
		case s.failed:
			out[p.Path] = decide.Failed
			if s.optOut && p.Optional {
				remove = append(remove, p)
			}
		case allRan(expectedEvents(p), s.ok):
			out[p.Path] = decide.Succeeded
		default:
			out[p.Path] = decide.NotRun
		}
	}
	return out, remove
}

// allRan: every expected event ran (at least one, if none are known).
func allRan(expected []string, ok map[string]bool) bool {
	if len(expected) == 0 {
		return len(ok) > 0
	}
	for _, ev := range expected {
		if !ok[ev] {
			return false
		}
	}
	return true
}

func label(p lockfile.Package) string { return fmt.Sprintf("%s@%s (%s)", p.Name, p.Version, p.Path) }
