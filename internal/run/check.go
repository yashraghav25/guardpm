package run

import (
	"fmt"
	"strings"

	"github.com/yashraghav25/guardpm/internal/lockfile"
	"github.com/yashraghav25/guardpm/internal/runlog"
)

// routing is the result of the completeness check (spec D11, M14).
type routing struct {
	Packages int // packages expected to run
	Ran      int // scripts that ran through the shim
	Denied   int // calls skipped because allowScripts denies them
	Deferred int // the project's own scripts, left for later
	Problems []string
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
		case runlog.Ran:
			if p.DeniedByNPM {
				problem("%s: its %s script ran, but allowScripts denies it", label(p), e.Event)
			}
			if ran[e.Path] == nil {
				ran[e.Path] = map[string]bool{}
			}
			ran[e.Path][e.Event] = true
			r.Ran++
		default:
			problem("%s: the shim recorded %q for its %s script", label(p), e.Action, e.Event)
		}
	}

	for _, p := range inv.Scripted() {
		if !runs(p) {
			continue
		}
		r.Packages++
		if len(p.Events) == 0 {
			if len(ran[p.Path]) == 0 {
				problem("%s: the lockfile says it has install scripts, but none reached guardpm's shim", label(p))
			}
			continue
		}
		for _, ev := range p.Events {
			ev, _, _ = strings.Cut(ev, " ") // "install (node-gyp rebuild)" is npm's install event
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

func label(p lockfile.Package) string { return fmt.Sprintf("%s@%s (%s)", p.Name, p.Version, p.Path) }
