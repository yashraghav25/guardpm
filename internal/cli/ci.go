package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/yashraghav25/guardpm/internal/lockfile"
	pipeline "github.com/yashraghav25/guardpm/internal/run"
)

// getwd and newRunEnv are swapped out in tests.
var (
	getwd     = os.Getwd
	newRunEnv = pipeline.System
)

func runCI(args []string, stdout, stderr io.Writer) int {
	plan := false
	for _, a := range args {
		switch a {
		case "--plan":
			plan = true
		default:
			fmt.Fprintf(stderr, "guardpm ci: unknown argument %q (usage: guardpm ci [--plan])\n", a)
			return ExitEnvUsage
		}
	}
	wd, err := getwd()
	if err != nil {
		fmt.Fprintf(stderr, "guardpm ci: can't read the current folder: %v\n", err)
		return ExitEnvUsage
	}
	if !plan {
		switch pipeline.CI(newRunEnv(wd), stdout, stderr) {
		case pipeline.OK:
			return ExitOK
		case pipeline.Incomplete:
			return ExitBlocked
		default:
			return ExitEnvUsage
		}
	}
	inv, err := lockfile.Load(os.DirFS(wd))
	var scope *lockfile.ScopeError
	switch {
	case errors.As(err, &scope):
		fmt.Fprintf(stderr, "guardpm ci: %v\n", scope)
		return ExitEnvUsage
	case err != nil:
		fmt.Fprintf(stderr, "guardpm ci: %v\n", err)
		return ExitInternal
	}
	writePlan(stdout, inv)
	return ExitOK
}

// writePlan describes what `guardpm ci` would do, without doing any of it.
// (Milestone M25 moves reporting into its own module.)
func writePlan(w io.Writer, inv lockfile.Inventory) {
	scripted := inv.Scripted()
	var run, denied []lockfile.Package
	for _, p := range scripted {
		if p.DeniedByNPM {
			denied = append(denied, p)
		} else {
			run = append(run, p)
		}
	}

	fmt.Fprintln(w, "guardpm ci --plan: nothing is installed or run.")
	fmt.Fprintln(w)
	fmt.Fprintf(w, "%s: lockfile v%d, %s, %d with install scripts.\n",
		inv.LockfileName, inv.LockfileVersion, count(len(inv.Packages), "package"), len(scripted))
	fmt.Fprintln(w)

	if len(run) == 0 {
		fmt.Fprintln(w, "No dependency install scripts would run.")
	} else {
		fmt.Fprintln(w, "Dependency install scripts guardpm would run, each in its own sandbox:")
		var table strings.Builder
		tw := tabwriter.NewWriter(&table, 0, 0, 3, ' ', 0)
		fmt.Fprintln(tw, "  PACKAGE\tSCRIPTS\tNOTES")
		for _, p := range run {
			fmt.Fprintf(tw, "  %s\t%s\t%s\n", label(p), events(p), notes(p))
		}
		tw.Flush()
		for _, line := range strings.SplitAfter(table.String(), "\n") {
			io.WriteString(w, strings.TrimRight(line, " \n")+strings.Repeat("\n", strings.Count(line, "\n")))
		}
	}

	if len(denied) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "Skipped, because your package.json allowScripts denies them (spec D16):")
		for _, p := range denied {
			fmt.Fprintf(w, "  %s\n", label(p))
		}
	}

	if len(inv.RootScripts) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintf(w, "Your project's own scripts, run unsandboxed after the dependencies (spec D3): %s\n", strings.Join(inv.RootScripts, ", "))
	}

	switch {
	case !inv.Installed:
		fmt.Fprintln(w)
		fmt.Fprintln(w, "Note: node_modules isn't installed, so packages whose only install step is npm's implicit")
		fmt.Fprintln(w, "`node-gyp rebuild` (a binding.gyp with no install script) can't be detected yet; the")
		fmt.Fprintln(w, "lockfile doesn't record them. `guardpm ci` checks again after fetching (spec D4).")
	case inv.StaleCount() > 0:
		verb := "don't"
		if inv.StaleCount() == 1 {
			verb = "doesn't"
		}
		fmt.Fprintln(w)
		fmt.Fprintf(w, "Note: %s in node_modules %s match the lockfile, so their scripts are taken from the\n", count(inv.StaleCount(), "package"), verb)
		fmt.Fprintln(w, "lockfile alone. `guardpm ci` reinstalls node_modules from the lockfile first.")
	}
}

// label is "name@version", plus the install path when it's nested.
func label(p lockfile.Package) string {
	s := p.Name + "@" + p.Version
	if p.Path != "node_modules/"+p.Name {
		s += " (" + p.Path + ")"
	}
	return s
}

func events(p lockfile.Package) string {
	if len(p.Events) == 0 {
		return "install scripts" // only the lockfile flag is known
	}
	return strings.Join(p.Events, ", ")
}

func notes(p lockfile.Package) string {
	var n []string
	if p.Reason == "binding.gyp" {
		n = append(n, "binding.gyp only; not flagged in the lockfile")
	}
	if p.Optional {
		n = append(n, "optional")
	}
	if p.Stale {
		n = append(n, "not installed as locked")
	}
	return strings.Join(n, "; ")
}

func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
