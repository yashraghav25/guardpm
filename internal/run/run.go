// Package run orchestrates `guardpm ci` (spec D3).
//
// Phases so far: 0 preflight, 1 fetch with no package code running (M8),
// 2 inventory of what's now installed, 3 install scripts via `npm rebuild`
// inside the outer sandbox (M12). Per-package inner sandboxes (M13), the
// completeness check (M14), policy outcomes (M15) and the project's own
// scripts (M24) come later; until then the output says what didn't happen.
package run

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/yashraghav25/guardpm/internal/doctor"
	"github.com/yashraghav25/guardpm/internal/lockfile"
	"github.com/yashraghav25/guardpm/internal/sandbox"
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

	// ProjectDir, Self and NodeDir are absolute paths: the project, the
	// guardpm binary, and the folder holding node.
	ProjectDir, Self, NodeDir string
	// NodeHeaders: node's installation has headers, so native addons build
	// offline with npm_config_nodedir (spec D6).
	NodeHeaders bool
	// TempDir is where the private run folder is created ("" = os.TempDir).
	TempDir string
	// Outer runs the outer sandbox and waits for it. When its command (npm)
	// exits, bwrap exits and every process inside dies with it (spec D6).
	Outer func(o sandbox.Outer, stdout, stderr io.Writer) (sandbox.Result, error)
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
	say("fetched %s; no package code ran.", plural(len(inv.Packages), "package"))
	toRun := running(inv)
	if len(toRun) == 0 {
		return finish(stdout, inv, "\nNo dependency install scripts need to run.")
	}

	// ---- phase 3: run install scripts with npm rebuild, inside the outer
	// sandbox. (Per-package inner sandboxes arrive in M13.) ----
	runDir, err := prepareRunDir(e.TempDir)
	if err != nil {
		return fail("preparing the run folder: %v", err)
	}
	defer os.RemoveAll(runDir)
	outer := sandbox.Outer{
		ProjectDir: e.ProjectDir,
		RunDir:     runDir,
		NodeDir:    e.NodeDir,
		Self:       e.Self,
		Env:        npmSandboxEnv(runDir, e.NodeDir, e.NodeHeaders),
		Command:    RebuildCommand,
	}
	say("running the install scripts of %s with `%s` inside guardpm's outer sandbox (no home folder, no network, no secrets)",
		plural(len(toRun), "package"), strings.Join(RebuildCommand, " "))
	res, err := e.Outer(outer, stdout, stderr)
	switch {
	case err != nil:
		return fail("couldn't start the outer sandbox: %v", err)
	case res.TimedOut:
		fmt.Fprintf(stderr, "guardpm ci: install scripts were stopped after %s; everything inside the sandbox was killed.\n", res.Duration.Round(time.Second))
		return Incomplete
	case res.ExitCode != 0:
		fmt.Fprintf(stderr, "guardpm ci: install scripts failed: `npm rebuild` exited with %d (see npm's output above). The sandbox and everything in it were stopped.\n", res.ExitCode)
		return Incomplete
	}
	return finish(stdout, inv, fmt.Sprintf(
		"\nInstall scripts ran for %s, inside guardpm's outer sandbox. They all shared it: per-package\nsandboxes and permissions arrive in milestones M13 and M15.",
		plural(len(toRun), "package")))
}

// RebuildCommand runs every dependency's install scripts through guardpm's
// shim. --dangerously-allow-all-scripts keeps npm's own allowScripts gate
// from stopping the rebuild before the shim sees anything; guardpm's policy
// decides instead, and npm's explicit denials are honoured by guardpm (D16).
var RebuildCommand = []string{"npm", "rebuild", "--script-shell=" + sandbox.ShimPath, "--dangerously-allow-all-scripts"}

// npmSandboxEnv points npm inside the outer sandbox at a config and cache in
// the run folder (not the user's), and at local node headers when there are
// any so native addons build without the network (spec D6).
func npmSandboxEnv(runDir, nodeDir string, headers bool) map[string]string {
	env := map[string]string{
		"npm_config_userconfig":      filepath.Join(runDir, "npmrc"),
		"npm_config_cache":           filepath.Join(runDir, "npm-cache"),
		"npm_config_update_notifier": "false",
		"npm_config_fund":            "false",
		"npm_config_audit":           "false",
	}
	if headers {
		env["npm_config_nodedir"] = filepath.Dir(nodeDir)
	}
	return env
}

// prepareRunDir creates guardpm's private run folder: an empty npm config, a
// cache, a HOME, and a passwd/group naming only the current user.
func prepareRunDir(tempDir string) (string, error) {
	dir, err := os.MkdirTemp(tempDir, "guardpm-run-")
	if err != nil {
		return "", err
	}
	uid, gid := os.Getuid(), os.Getgid()
	home := filepath.Join(dir, "home")
	files := map[string]string{
		"npmrc":  "# Written by guardpm for npm inside its outer sandbox (spec D6). No credentials.\n",
		"passwd": fmt.Sprintf("guardpm:x:%d:%d:guardpm sandbox:%s:/bin/sh\n", uid, gid, home),
		"group":  fmt.Sprintf("guardpm:x:%d:\n", gid),
	}
	for _, sub := range []string{"home", "npm-cache"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0o700); err != nil {
			os.RemoveAll(dir)
			return "", err
		}
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			os.RemoveAll(dir)
			return "", err
		}
	}
	return dir, nil
}

// npmNoScripts returns the arguments and environment for running npm so that
// it never runs package code: --ignore-scripts on the command line, and
// npm_config_ignore_scripts=true in the environment with every other
// spelling of that variable removed (npm reads them case-insensitively).
//
// This is the ONLY way npm runs on the host (milestone M8 review focus); the
// unit tests check every host npm call CI makes. The one npm that does run
// scripts, RebuildCommand, only ever runs inside the outer sandbox.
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

// running lists the scripted packages guardpm runs (all but npm-denied ones).
func running(inv lockfile.Inventory) []lockfile.Package {
	var out []lockfile.Package
	for _, p := range inv.Scripted() {
		if !p.DeniedByNPM {
			out = append(out, p)
		}
	}
	return out
}

// finish reports the end of a run whose dependency scripts are done (or
// weren't needed), and whether anything is still left to run.
func finish(w io.Writer, inv lockfile.Inventory, summary string) Outcome {
	fmt.Fprintln(w, summary)
	var denied []string
	for _, p := range inv.Scripted() {
		if p.DeniedByNPM {
			denied = append(denied, p.Name+"@"+p.Version)
		}
	}
	if len(denied) > 0 {
		fmt.Fprintf(w, "\nSkipped on purpose, because your package.json allowScripts denies them (spec D16):\n  %s\n", strings.Join(denied, "\n  "))
	}
	if len(inv.RootScripts) > 0 {
		fmt.Fprintf(w, "\nYour project's own scripts (%s) haven't run yet (milestone M24), so this install is incomplete.\n",
			strings.Join(inv.RootScripts, ", "))
		return Incomplete
	}
	fmt.Fprintln(w, "\nDone.")
	return OK
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// errNoNpm is returned by the real Npm runner when npm isn't on PATH.
var errNoNpm = errors.New("npm not found on PATH")
