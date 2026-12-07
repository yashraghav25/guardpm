// Package run orchestrates `guardpm ci` (spec D3).
//
// Milestone M8 implements phase 0 (preflight), phase 1 (fetch with no package
// code running) and phase 2 (inventory of what's now installed). Running the
// install scripts in sandboxes arrives in later milestones; until then the
// install ends as Incomplete and says exactly what didn't run.
package run

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"text/tabwriter"

	"github.com/yashraghav25/guardpm/internal/doctor"
	"github.com/yashraghav25/guardpm/internal/lockfile"
)

// Outcome of a run; the CLI maps it to an exit code (spec D12).
type Outcome int

const (
	OK         Outcome = iota // everything that should run has run (exit 0)
	Incomplete                // installed, but install scripts didn't run (exit 1)
	EnvError                  // a machine, project or npm problem (exit 2)
)

// Env is everything a run touches, so the orchestration can be tested
// without npm, bwrap or a real project.
type Env struct {
	// FS reads the project folder. It's called again after fetching.
	FS func() fs.FS
	// Lstat stats a path relative to the project folder without following
	// symlinks.
	Lstat func(name string) (fs.FileInfo, error)
	// Doctor checks the machine (spec D12, D18).
	Doctor func() doctor.Report
	// Npm runs npm in the project folder with exactly these arguments and
	// environment, streaming its output, and returns its exit code. An error
	// means npm couldn't be started at all.
	Npm func(args, env []string, stdout, stderr io.Writer) (int, error)
	// Environ is the environment npm inherits (the user's npm config and
	// registry credentials are needed to fetch; spec D3 phase 1).
	Environ []string
}

// CI runs `guardpm ci`.
func CI(e Env, stdout, stderr io.Writer) Outcome {
	say := func(format string, a ...any) { fmt.Fprintf(stdout, "guardpm ci: "+format+"\n", a...) }
	fail := func(format string, a ...any) Outcome {
		fmt.Fprintf(stderr, "guardpm ci: "+format+"\n", a...)
		return EnvError
	}

	// ---- phase 0: preflight. Nothing has been changed yet. ----
	if _, err := lockfile.Load(e.FS()); err != nil {
		return fail("%v", err)
	}
	if fi, err := e.Lstat("node_modules"); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
		return fail("node_modules is a symlink; guardpm installs only into a real node_modules folder inside the project (spec D14). Remove the link and run again.")
	}
	rep := e.Doctor()
	if rep.Failed() {
		var b strings.Builder
		doctor.RenderProblems(&b, rep)
		return fail("this machine can't run guardpm's sandboxes, so nothing was installed:\n\n%s\nRun `guardpm doctor` for the full report.", b.String())
	}
	if rep.Count(doctor.Warn) > 0 {
		var b strings.Builder
		doctor.RenderProblems(&b, rep)
		fmt.Fprintf(stderr, "guardpm ci: warning:\n%s\n", b.String())
	}

	// ---- phase 1: fetch, with no package code running. ----
	args, env := npmNoScripts(e.Environ, "ci")
	say("fetching packages with `npm %s` (no package code runs)", strings.Join(args, " "))
	code, err := e.Npm(args, env, stdout, stderr)
	switch {
	case err != nil:
		return fail("couldn't run npm: %v", err)
	case code != 0:
		return fail("`npm %s` failed with exit code %d (see npm's output above); node_modules may be incomplete. No package code ran.", strings.Join(args, " "), code)
	}

	// ---- phase 2: what's installed now, including binding.gyp packages
	// that only an installed package reveals (spec D4). ----
	inv, err := lockfile.Load(e.FS())
	if err != nil {
		return fail("reading the project after fetching: %v", err)
	}
	report(stdout, inv)
	if pending(inv) {
		return Incomplete
	}
	return OK
}

// npmNoScripts returns the arguments and environment for running npm so that
// it never runs package code: --ignore-scripts on the command line, and
// npm_config_ignore_scripts=true in the environment with every other
// spelling of that variable removed (npm reads them case-insensitively).
//
// This is the ONLY way package code reaches npm in this package (milestone M8
// review focus); the unit tests check every npm call CI makes.
func npmNoScripts(environ []string, args ...string) ([]string, []string) {
	env := make([]string, 0, len(environ)+1)
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if strings.EqualFold(name, "npm_config_ignore_scripts") || strings.EqualFold(name, "npm_config_ignore-scripts") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "npm_config_ignore_scripts=true")
	return append(append([]string{}, args...), "--ignore-scripts"), env
}

// pending reports whether anything that `npm ci` would run hasn't run.
func pending(inv lockfile.Inventory) bool {
	for _, p := range inv.Scripted() {
		if !p.DeniedByNPM {
			return true
		}
	}
	return len(inv.RootScripts) > 0
}

func report(w io.Writer, inv lockfile.Inventory) {
	var run, denied []lockfile.Package
	for _, p := range inv.Scripted() {
		if p.DeniedByNPM {
			denied = append(denied, p)
		} else {
			run = append(run, p)
		}
	}
	fmt.Fprintf(w, "guardpm ci: fetched %s; no package code ran.\n", plural(len(inv.Packages), "package"))

	if len(run) > 0 {
		have := "packages have"
		if len(run) == 1 {
			have = "package has"
		}
		fmt.Fprintf(w, "\n%d %s install scripts, and running them in sandboxes isn't implemented yet (milestone M12):\n", len(run), have)
		tw := tabwriter.NewWriter(w, 0, 0, 3, ' ', 0)
		for _, p := range run {
			events := strings.Join(p.Events, ", ")
			if events == "" {
				events = "install scripts"
			}
			fmt.Fprintf(tw, "  %s@%s\t%s\n", p.Name, p.Version, events)
		}
		tw.Flush()
	}
	if len(denied) > 0 {
		fmt.Fprintf(w, "\nSkipped on purpose, because your package.json allowScripts denies them (spec D16):\n")
		for _, p := range denied {
			fmt.Fprintf(w, "  %s@%s\n", p.Name, p.Version)
		}
	}
	if len(inv.RootScripts) > 0 {
		fmt.Fprintf(w, "\nYour project's own scripts (%s) haven't run either (milestone M24).\n", strings.Join(inv.RootScripts, ", "))
	}
	if pending(inv) {
		fmt.Fprintf(w, "\nThis install is incomplete: every package is in node_modules, but the install scripts above haven't run.\n")
	} else {
		fmt.Fprintf(w, "\nDone: no install scripts needed to run.\n")
	}
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// errNoNpm is returned by the real Npm runner when npm isn't on PATH.
var errNoNpm = errors.New("npm not found on PATH")
