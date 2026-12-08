package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/yashraghav25/guardpm/internal/decide"
	"github.com/yashraghav25/guardpm/internal/lockfile"
	"github.com/yashraghav25/guardpm/internal/policy"
	pipeline "github.com/yashraghav25/guardpm/internal/run"
)

// getwd and newRunEnv are swapped out in tests.
var (
	getwd     = os.Getwd
	newRunEnv = pipeline.System
)

var usages = map[string]string{
	"ci":      "usage: guardpm ci [--frozen-policy] [--json FILE] [--script-timeout DUR] [--plan]",
	"install": "usage: guardpm install <package>… [--frozen-policy] [--json FILE] [--script-timeout DUR]",
}

// maxScriptTimeout is the outer sandbox's own limit for the whole `npm
// rebuild`: a longer per-script limit could never apply.
const maxScriptTimeout = 2 * time.Hour

func runCI(args []string, stdout, stderr io.Writer) int {
	return runPipeline("ci", args, stdout, stderr)
}

// runInstall is `guardpm install <package>…` (spec D3, milestone M26):
// `npm install --ignore-scripts` adds them, then the same pipeline as ci.
func runInstall(args []string, stdout, stderr io.Writer) int {
	return runPipeline("install", args, stdout, stderr)
}

// runPipeline parses the flags `guardpm ci` and `guardpm install` share and
// runs the pipeline.
//
// The M26 review focus: nothing but package specs ever reaches npm from the
// command line. Every argument that looks like an option is one of
// guardpm's own, or refused: an npm option passed along could re-enable
// scripts (--foreground-scripts, --ignore-scripts=false, …).
func runPipeline(cmd string, args []string, stdout, stderr io.Writer) int {
	usage := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "guardpm "+cmd+": "+format+" ("+usages[cmd]+")\n", a...)
		return ExitEnvUsage
	}
	plan, frozen := false, false
	var jsonFile string
	var timeout time.Duration
	var specs []string
	onlySpecs := false // after "--"
	for i := 0; i < len(args); i++ {
		a := args[i]
		if onlySpecs || !strings.HasPrefix(a, "-") {
			if cmd != "install" {
				return usage("unknown argument %q", a)
			}
			if err := pipeline.CheckSpec(a); err != nil {
				return usage("%v", err)
			}
			specs = append(specs, a)
			continue
		}
		name, value, hasValue := strings.Cut(a, "=")
		switch name {
		case "--json", "--script-timeout":
			if !hasValue {
				if i+1 >= len(args) {
					return usage("%s needs a value", name)
				}
				i++
				value = args[i]
			}
			if name == "--json" {
				if value == "" {
					return usage("--json needs a file name")
				}
				jsonFile = value
				continue
			}
			d, err := time.ParseDuration(value)
			if err != nil || d < time.Second || d > maxScriptTimeout {
				return usage("--script-timeout %q: give a duration from 1s to %s, like 90s or 15m", value, maxScriptTimeout)
			}
			timeout = d
			continue
		}
		switch {
		case a == "--plan" && cmd == "ci":
			plan = true
		case a == "--frozen-policy":
			frozen = true
		case a == "--" && cmd == "install":
			onlySpecs = true
		case cmd == "install":
			return usage("%q isn't one of guardpm's options, and guardpm passes nothing but package names to npm: an npm option could turn install scripts back on", a)
		default:
			return usage("unknown argument %q", a)
		}
	}
	if cmd == "install" && len(specs) == 0 {
		return usage("name the packages to add")
	}
	if plan && jsonFile != "" {
		return usage("--json is for a run; --plan only prints what a run would do")
	}
	wd, err := getwd()
	if err != nil {
		fmt.Fprintf(stderr, "guardpm %s: can't read the current folder: %v\n", cmd, err)
		return ExitEnvUsage
	}
	if jsonFile != "" {
		// Checked now, not after a whole install.
		if !filepath.IsAbs(jsonFile) {
			jsonFile = filepath.Join(wd, jsonFile)
		}
		if fi, err := os.Stat(filepath.Dir(jsonFile)); err != nil || !fi.IsDir() {
			return usage("--json %s: its folder doesn't exist", jsonFile)
		}
		if fi, err := os.Stat(jsonFile); err == nil && fi.IsDir() {
			return usage("--json %s is a folder", jsonFile)
		}
	}
	if !plan {
		env := newRunEnv(wd)
		env.FrozenPolicy = frozen
		env.JSONFile, env.Version = jsonFile, version
		env.Install = specs
		if timeout > 0 {
			env.ScriptTimeout = timeout
		}
		interrupt, stopListening := interruptible(stderr, cmd)
		defer stopListening()
		env.Interrupt = interrupt
		switch o := pipeline.CI(env, stdout, stderr); o {
		case pipeline.OK:
			return ExitOK
		case pipeline.Incomplete:
			return ExitBlocked
		case pipeline.Interrupted:
			return pipeline.ExitCode(o, interrupt)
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
	pol, exists, err := policy.ReadFile(wd)
	if err != nil {
		fmt.Fprintf(stderr, "guardpm ci: %v\n", err)
		return ExitEnvUsage
	}
	writePlan(stdout, inv, decide.Decide(inv, pol), exists, len(pol.Packages))
	return ExitOK
}

// writePlan describes what `guardpm ci` would do, without doing any of it.
// (Milestone M25 moves reporting into its own module.)
func writePlan(w io.Writer, inv lockfile.Inventory, plan decide.Plan, policyExists bool, approvedNames int) {
	var run, denied []decide.Decision
	counts := map[decide.Status]int{}
	for _, d := range plan.Decisions {
		if d.Runs() {
			run = append(run, d)
			counts[d.Status]++
		} else {
			denied = append(denied, d)
		}
	}

	fmt.Fprintln(w, "guardpm ci --plan: nothing is installed or run.")
	fmt.Fprintln(w)
	fmt.Fprintf(w, "%s: lockfile v%d, %s, %d with install scripts.\n",
		inv.LockfileName, inv.LockfileVersion, count(len(inv.Packages), "package"), len(plan.Decisions))
	if policyExists {
		fmt.Fprintf(w, "%s: %s approved.\n", policy.FileName, count(approvedNames, "package"))
	} else {
		fmt.Fprintf(w, "No %s yet: every package with install scripts is new and would run with no permissions (spec D5).\n", policy.FileName)
	}
	fmt.Fprintln(w)

	if len(run) == 0 {
		fmt.Fprintln(w, "No dependency install scripts would run.")
	} else {
		fmt.Fprintf(w, "Dependency install scripts guardpm would run, each in its own sandbox (%d approved, %d changed, %d new):\n",
			counts[decide.Approved], counts[decide.Changed], counts[decide.New])
		var table strings.Builder
		tw := tabwriter.NewWriter(&table, 0, 0, 3, ' ', 0)
		fmt.Fprintln(tw, "  PACKAGE\tSCRIPTS\tSTATUS\tRUNS WITH\tNOTES")
		for _, d := range run {
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n", label(d.Package), events(d.Package), d.Describe(), decide.FormatPermissions(d.Permissions), notes(d))
		}
		tw.Flush()
		for _, line := range strings.SplitAfter(table.String(), "\n") {
			io.WriteString(w, strings.TrimRight(line, " \n")+strings.Repeat("\n", strings.Count(line, "\n")))
		}
		if outer := decide.FormatPermissions(plan.Outer); outer != "none" {
			fmt.Fprintf(w, "\nThe sandbox running npm itself gets all of these combined (spec D3): %s\n", outer)
		}
	}

	if len(denied) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "Skipped, because your package.json allowScripts denies them (spec D16):")
		for _, d := range denied {
			fmt.Fprintf(w, "  %s\n", label(d.Package))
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

func notes(d decide.Decision) string {
	p := d.Package
	var n []string
	if d.SameVersionNewContents {
		n = append(n, "SAME VERSION, DIFFERENT CONTENTS: re-published or tampered?")
	}
	if d.Unpinnable {
		n = append(n, "no integrity in the lockfile, so it can't be pinned")
	}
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
