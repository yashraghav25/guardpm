// Package approve is `guardpm approve` (spec D5, milestone M16): the one
// place where a package's permissions grow, and only by what a human asked
// for on the command line.
//
// It's pure: it takes the inventory and the policy and returns the new
// policy, so every rule is tested without files.
package approve

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/yashraghav25/guardpm/internal/allow"
	"github.com/yashraghav25/guardpm/internal/decide"
	"github.com/yashraghav25/guardpm/internal/lockfile"
	"github.com/yashraghav25/guardpm/internal/policy"
)

// Request is one `guardpm approve` command line.
type Request struct {
	Name      string
	Grant     policy.Permissions // --net, --build-tools, --env, --exec-own, --allow-program
	Note      string             // --note; "" keeps the current note
	NoteGiven bool
	// CheckProgram looks a granted program up on this machine (the CLI sets
	// it to allow.CheckProgram): an error refuses the grant, such as a name
	// that turns out to be the same file as curl, or a setuid program;
	// notInstalled only warns, since the grant may be for other machines.
	// nil skips the check (unit tests of everything else).
	CheckProgram func(name string) (notInstalled bool, err error)
}

// Result is what approving changes.
type Result struct {
	Policy  *policy.Policy // the new policy (the input isn't modified)
	Pinned  []policy.Pin   // installed versions newly pinned
	Before  policy.Permissions
	After   policy.Permissions
	Changed bool
	// Warnings the human should read before committing.
	Warnings []string
}

// Error is a refusal: the request can't be applied as given. The policy is
// never half-changed.
type Error struct{ Problems []string }

func (e *Error) Error() string { return strings.Join(e.Problems, "\n") }

// Validate checks the request's own values (the M16 review focus): the
// package name, every host and every environment variable name. All problems
// are reported at once.
func (r Request) Validate() error {
	var problems []string
	if err := policy.ValidPackageName(r.Name); err != nil {
		problems = append(problems, err.Error())
	}
	for _, h := range r.Grant.Network {
		if err := policy.ValidHost(h); err != nil {
			problems = append(problems, "--net "+h+": "+err.Error())
		}
	}
	for _, name := range r.Grant.Env {
		if err := policy.ValidEnvName(name); err != nil {
			problems = append(problems, "--env "+name+": "+err.Error())
		}
	}
	// Programs (M17c, the review focus): the name rules the policy loader
	// also applies, then the file the name stands for on this machine.
	for _, name := range r.Grant.Programs {
		switch err := policy.ValidProgram(name); {
		case err != nil:
			problems = append(problems, "--allow-program "+name+": "+err.Error())
		case slices.Contains(allow.Default, name):
			problems = append(problems, "--allow-program "+name+": every install script may already run it")
		case r.CheckProgram != nil:
			if _, err := r.CheckProgram(name); err != nil {
				problems = append(problems, "--allow-program "+name+": "+err.Error())
			}
		}
	}
	// A note is read by reviewers, in diffs and terminals: no escape
	// sequences or carriage returns that could disguise what it says.
	if strings.ContainsFunc(r.Note, func(c rune) bool { return unicode.IsControl(c) && c != '\n' && c != '\t' }) {
		problems = append(problems, "--note: control characters (other than tab and newline) aren't allowed")
	}
	if len(problems) > 0 {
		return &Error{Problems: problems}
	}
	return nil
}

// Apply approves r.Name on a copy of pol: it pins every installed version
// with install scripts and adds r's grants to the name's existing ones
// (grants only ever merge; removing one is a hand edit, visible in review).
func Apply(inv lockfile.Inventory, pol *policy.Policy, r Request) (Result, error) {
	if err := r.Validate(); err != nil {
		return Result{}, err
	}
	installed, err := find(inv, r.Name)
	if err != nil {
		return Result{}, err
	}

	next := pol.Clone()
	res := Result{Policy: next}
	if e, ok := pol.Packages[r.Name]; ok {
		res.Before = e.Permissions
	}
	var unpinnable []string
	for _, p := range installed {
		if p.Integrity == "" {
			unpinnable = append(unpinnable, p.Version+" at "+p.Path)
			continue
		}
		pin := policy.Pin{Version: p.Version, Integrity: p.Integrity}
		if next.AddPin(r.Name, pin) {
			res.Pinned = append(res.Pinned, pin)
		}
	}
	if _, ok := next.Packages[r.Name]; !ok {
		return Result{}, &Error{Problems: []string{fmt.Sprintf(
			"%s can't be pinned: package-lock.json has no integrity for %s, so there's nothing to tie an approval to", r.Name, strings.Join(unpinnable, ", "))}}
	}
	if len(unpinnable) > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf(
			"%s %s has no integrity in package-lock.json, so it can't be pinned; it stays \"new\" and runs with no permissions", r.Name, strings.Join(unpinnable, ", ")))
	}
	granted := next.Grant(r.Name, r.Grant)
	e := next.Packages[r.Name]
	noteChanged := r.NoteGiven && e.Note != r.Note
	if r.NoteGiven {
		e.Note = r.Note
	}
	res.After = e.Permissions
	res.Changed = len(res.Pinned) > 0 || noteChanged || granted

	if res.After.ExecOwnFiles && len(res.After.Network) > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf(
			"%s may now both reach the network (%s) and run files from its own folder: together, that lets it download a program and run it (spec D7)",
			r.Name, strings.Join(res.After.Network, ", ")))
	}
	for _, p := range installed {
		if p.DeniedByNPM {
			res.Warnings = append(res.Warnings, fmt.Sprintf(
				"your package.json allowScripts denies %s, so guardpm skips its scripts whatever this policy says (spec D16)", r.Name))
			break
		}
	}
	if r.CheckProgram != nil {
		for _, name := range r.Grant.Programs {
			if missing, _ := r.CheckProgram(name); missing {
				res.Warnings = append(res.Warnings, fmt.Sprintf(
					"%s isn't installed on this machine; the grant takes effect wherever it is", name))
			}
		}
	}
	// The result must be a policy guardpm would load back.
	if err := next.Validate(); err != nil {
		return Result{}, fmt.Errorf("approving %s would leave an invalid policy: %w", r.Name, err)
	}
	return res, nil
}

// find returns the installed packages named name that have install scripts,
// or an error with a hint.
func find(inv lockfile.Inventory, name string) ([]lockfile.Package, error) {
	var scripted []lockfile.Package
	found := false
	var names []string
	seen := map[string]bool{}
	for _, p := range inv.Packages {
		if p.Name == name {
			found = true
			if p.Scripted {
				scripted = append(scripted, p)
			}
		}
		if p.Scripted && !seen[p.Name] {
			seen[p.Name] = true
			names = append(names, p.Name)
		}
	}
	sort.Strings(names)
	switch {
	case len(scripted) > 0:
		return scripted, nil
	case found && !inv.Installed:
		return nil, &Error{Problems: []string{fmt.Sprintf(
			"%s has no install scripts according to package-lock.json, and node_modules isn't installed, so a binding.gyp build can't be ruled out yet. Run `guardpm ci` first, then approve what it reports.", name)}}
	case found:
		return nil, &Error{Problems: []string{fmt.Sprintf(
			"%s has no install scripts, so there's nothing to approve: guardpm only tracks packages with install scripts.%s", name, scriptedHint(names))}}
	}
	msg := fmt.Sprintf("%s isn't in package-lock.json.", name)
	if hint := policy.Closest(name, names); hint != "" {
		msg += fmt.Sprintf(" Did you mean %s?", hint)
	} else {
		msg += scriptedHint(names)
	}
	return nil, &Error{Problems: []string{msg}}
}

func scriptedHint(names []string) string {
	if len(names) == 0 {
		return " No installed package has install scripts."
	}
	const max = 10
	shown := names
	more := ""
	if len(names) > max {
		shown, more = names[:max], fmt.Sprintf(", and %d more", len(names)-max)
	}
	return fmt.Sprintf(" Packages with install scripts: %s%s.", strings.Join(shown, ", "), more)
}

// Describe is a one-line summary of the permissions after approving.
func (r Result) Describe() string { return decide.FormatPermissions(r.After) }
