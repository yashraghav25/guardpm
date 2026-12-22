package cli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/yashraghav25/guardpm/internal/allow"
	"github.com/yashraghav25/guardpm/internal/runlog"
	"github.com/yashraghav25/guardpm/internal/runplan"
	"github.com/yashraghav25/guardpm/internal/sandbox"
)

// timeoutExit is the exit code for a script stopped at its time limit (as
// coreutils' `timeout` uses).
const timeoutExit = 124

// runShim is the script shell npm is given inside the outer sandbox
// (`npm rebuild --script-shell=<shim>`, spec D3/D7). npm runs every install
// script as `<shim> -c <script>`, in the script's package folder.
//
// Milestone M13: the shim identifies the package (runplan.Identify), then
// runs the script in that package's own inner sandbox, nested inside the
// outer one: only its own folder writable, no network, a clean environment,
// a time limit, and nothing left running when it ends. Milestone M14: every
// call it can attribute is recorded in the run log.
func runShim(args []string, stdout, stderr io.Writer) int {
	refuse := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "guardpm shim: refusing to run: "+format+"\n", a...)
		return ExitEnvUsage
	}
	if len(args) != 2 || args[0] != "-c" {
		return refuse("npm calls its script shell as `-c <script>`, but got %q", args)
	}
	script := args[1]
	planPath := os.Getenv(sandbox.PlanEnv)
	if planPath == "" {
		return refuse("not inside guardpm's outer sandbox (%s isn't set)", sandbox.PlanEnv)
	}
	plan, err := runplan.Read(planPath)
	if err != nil {
		return refuse("reading guardpm's plan: %v", err)
	}
	wd, err := os.Getwd()
	if err != nil {
		return refuse("%v", err)
	}

	// From here on every call is recorded in the run log (spec D11, M14),
	// which guardpm checks against the inventory once npm is done.
	id := plan.Identify(wd, os.Getenv)
	entry := runlog.Entry{
		Path:    logPath(plan.ProjectDir, wd),
		Name:    id.Package.Name,
		Version: id.Package.Version,
		Event:   os.Getenv("npm_lifecycle_event"),
		Start:   time.Now().UTC(),
	}
	record := func(a runlog.Action) error {
		entry.Action = a
		return runlog.Append(plan.RunLog, entry)
	}
	refuseAndRecord := func(format string, a ...any) int {
		entry.Reason = fmt.Sprintf(format, a...)
		if err := record(runlog.Refused); err != nil {
			fmt.Fprintf(stderr, "guardpm shim: %v\n", err)
		}
		return refuse("%s", entry.Reason)
	}
	// skip records a call that doesn't run, and only then lets npm go on.
	skip := func(a runlog.Action, format string, args ...any) int {
		if err := record(a); err != nil {
			return refuse("%v", err)
		}
		fmt.Fprintf(stderr, format, args...)
		return ExitOK
	}
	switch id.Action {
	case runplan.Refuse:
		return refuseAndRecord("%s", id.Reason)
	case runplan.DeferRoot:
		return skip(runlog.DeferredRoot, "guardpm: deferring your project's own %q script: it runs after the dependencies have passed (spec D3, phase 5)\n", entry.Event)
	case runplan.SkipDenied:
		return skip(runlog.DeniedByNPM, "guardpm: skipping %s@%s %s: your package.json allowScripts denies it (spec D16)\n", entry.Name, entry.Version, entry.Event)
	}
	optional := id.Package.Optional
	if optional {
		// npm ci stops an optional package's scripts at its first failure;
		// npm rebuild, told that failure "succeeded", would go on (D17).
		failed, err := runlog.HasOptionalFailure(plan.RunLog, entry.Path)
		if err != nil {
			return refuseAndRecord("%v", err)
		}
		if failed {
			entry.Reason = "not run: an earlier script of this optional package failed, so it's being removed"
			return skip(runlog.OptionalFailed, "guardpm: skipping %s@%s %s: an earlier script of this optional dependency failed\n", entry.Name, entry.Version, entry.Event)
		}
	}

	// Its own proxy socket, and only that one (spec D8, M19 review focus).
	// Every package that runs has one, even without network grants, so its
	// attempts are refused and logged rather than invisible.
	if id.Package.Socket == "" {
		return refuseAndRecord("%s@%s has no proxy socket in guardpm's plan", entry.Name, entry.Version)
	}
	// Its own decoy home and tokens (spec D10, M21): a harvester must find
	// fakes, never an empty home that looks like a sandbox.
	if id.Package.Home == "" || len(id.Package.DecoyEnv) == 0 {
		return refuseAndRecord("%s@%s has no decoy home in guardpm's plan", entry.Name, entry.Version)
	}

	// This binary, for the inner sandbox's __exec helper. Inside the outer
	// sandbox that's sandbox.InsideSelf.
	self, err := os.Executable()
	if err == nil {
		self, err = filepath.EvalSymlinks(self)
	}
	if err != nil {
		return refuseAndRecord("finding guardpm's own binary: %v", err)
	}
	// The programs it may run and where it may write, from its permissions
	// (spec D7, M17). __exec applies them with Landlock inside the sandbox.
	layout := allow.Layout{NodeDir: plan.NodeDir, ProjectDir: plan.ProjectDir, PackageDir: wd,
		BinDirs: binDirs(os.Getenv("PATH"), plan.ProjectDir)}
	for _, p := range id.Package.Dependencies {
		layout.DepDirs = append(layout.DepDirs, filepath.Join(plan.ProjectDir, p))
	}
	for _, p := range plan.Packages {
		if !p.DeniedByNPM {
			layout.RunningDirs = append(layout.RunningDirs, filepath.Join(plan.ProjectDir, p.Path))
		}
	}
	perms := id.Package.Permissions
	rules, err := allow.For(allow.OS{}, allow.Grants{
		BuildTools: perms.BuildTools, ExecOwnFiles: perms.ExecOwnFiles, ExecDeps: perms.ExecDeps, Programs: perms.Programs,
	}, layout)
	if err != nil {
		return refuseAndRecord("%v", err)
	}
	for _, name := range rules.Missing {
		fmt.Fprintf(stderr, "guardpm: %s@%s is granted the program %s, but it isn't installed on this machine\n",
			entry.Name, entry.Version, name)
	}
	command := []string{sandbox.InsideSelf, "__exec"}
	for _, p := range rules.Exec {
		command = append(command, "--exec", p)
	}
	for _, p := range rules.Write {
		command = append(command, "--write", p)
	}
	command = append(command, "--", "/bin/sh", "-c", script)
	env := withDecoys(scriptEnv(os.Environ(), perms.Env), id.Package.DecoyEnv)
	maps.DeleteFunc(env, func(_, v string) bool { return strings.Contains(v, filepath.Dir(plan.RunLog)) })
	in := sandbox.Inner{
		NodeModules: filepath.Join(plan.ProjectDir, "node_modules"),
		PackageDir:  wd,
		NodeDir:     plan.NodeDir,
		Self:        self,
		Hardening:   plan.Hardening,
		Env:         env,
		HomeDir:     id.Package.Home,
		Path:        os.Getenv("PATH"), // npm's, for this script (see sandbox.Inner.Path)
		ProxySocket: id.Package.Socket,
		Report:      true,
		Command:     command,
	}
	bwargs, err := in.Args()
	if err != nil {
		return refuseAndRecord("%v", err)
	}
	bwrap, err := exec.LookPath("bwrap")
	if err != nil {
		return refuseAndRecord("bubblewrap isn't available inside the outer sandbox: %v", err)
	}
	timeout := time.Duration(plan.ScriptTimeoutSeconds) * time.Second
	errTail := &tail{max: 64 << 10} // to explain a failure afterwards
	// The end of its output, both streams, for the report (M25): in the run
	// folder as it comes, so it's there even if the sandbox is killed.
	scriptOut, scriptErr := stdout, io.MultiWriter(stderr, errTail)
	if out := openOutputLog(plan.OutputFile(id.Package.Path)); out != nil {
		defer out.Close()
		fmt.Fprintf(out, "> %s: %s\n", entry.Event, firstLine(script))
		scriptOut, scriptErr = io.MultiWriter(stdout, out), io.MultiWriter(stderr, errTail, out)
	}
	var watched bytes.Buffer
	res, err := sandbox.RunReported(context.Background(), bwrap, bwargs, timeout, scriptOut, scriptErr, &watched)
	if err != nil {
		return refuseAndRecord("starting %s@%s's sandbox: %v", entry.Name, entry.Version, err)
	}
	code := res.ExitCode
	if res.TimedOut {
		fmt.Fprintf(stderr, "guardpm: %s@%s %s was stopped after %s (its time limit); everything it started was killed\n",
			entry.Name, entry.Version, entry.Event, timeout)
		code = timeoutExit
	}
	refusedPrograms, refused := refusals(&watched, plan.ProjectDir)
	entry.Refused = refused
	entry.HomePath = homeWrite(errTail.String()) // even if it exits 0: puppeteer only warns
	if code != 0 {
		// Name any program Landlock kept it from running, and the grant
		// that would allow it (spec D7: "tried to execute <file>").
		entry.TriedToExecute = triedToExecute(errTail.String(), wd, os.Getenv("PATH"), rules)
		for _, p := range entry.TriedToExecute {
			kind, program := allow.Classify(allow.OS{}, layout, p)
			fmt.Fprintf(stderr, "guardpm: %s@%s tried to execute %s, which its permissions don't allow: %s\n",
				entry.Name, entry.Version, p, grantHint(kind, entry.Name, program))
			entry.Allow = append(entry.Allow, grantFlag(kind, program))
		}
		if len(entry.TriedToExecute) == 0 && entry.HomePath == "" && !res.TimedOut {
			entry.MayNeed = neededFor(refusedPrograms, layout)
			entry.SawNeed = len(entry.MayNeed) > 0
			if !entry.SawNeed {
				entry.MayNeed = mayNeed(script, wd, layout, perms)
			}
		}
	}
	entry.DurationMs, entry.ExitCode, entry.TimedOut = res.Duration.Milliseconds(), code, res.TimedOut
	action := runlog.Ran
	// An optional package whose script fails on its own is removed and the
	// install goes on, as with npm ci (spec D17). A stop by guardpm itself
	// (the time limit; later, hard blocks) is never softened.
	if optional && code != 0 && !res.TimedOut {
		action = runlog.OptionalFailed
	}
	if err := record(action); err != nil {
		// The script ran, but guardpm can't vouch for it: fail the install.
		fmt.Fprintf(stderr, "guardpm shim: %s@%s %s ran, but %v\n", entry.Name, entry.Version, entry.Event, err)
		return ExitEnvUsage
	}
	if action == runlog.OptionalFailed {
		fmt.Fprintf(stderr, "guardpm: %s@%s %s failed with exit code %d; it's an optional dependency, so like npm ci, guardpm removes it and carries on (spec D17)\n",
			entry.Name, entry.Version, entry.Event, code)
		return ExitOK
	}
	return code
}

// binDirs are the project's node_modules/.bin folders on path, which npm
// puts there for the script.
func binDirs(path, project string) []string {
	var out []string
	for _, dir := range filepath.SplitList(path) {
		if filepath.Base(dir) == ".bin" && strings.HasPrefix(filepath.Clean(dir), filepath.Join(project, "node_modules")+"/") {
			out = append(out, filepath.Clean(dir))
		}
	}
	return out
}

// logPath is how the run log names the folder npm ran a script in: the
// install path relative to the project, "" for the project itself, and the
// absolute folder for anything outside it.
func logPath(project, wd string) string {
	wd = filepath.Clean(wd)
	if wd == project {
		return ""
	}
	if rel, err := filepath.Rel(project, wd); err == nil && rel != ".." && !strings.HasPrefix(rel, "../") {
		return filepath.ToSlash(rel)
	}
	return wd
}

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// withDecoys adds this package's decoy tokens (D9, D10): fakes from the
// plan, never the outer sandbox's (npm passes those along too, but scriptEnv
// keeps only npm's variables and the package's grants).
func withDecoys(env, decoys map[string]string) map[string]string {
	for k, v := range decoys {
		env[k] = v
	}
	return env
}

// scriptEnv is what a script's inner sandbox gets from the environment npm
// gave the shim (spec D9): npm's own variables, and the variables granted to
// this package and to no other. The outer sandbox holds every package's
// grants (the union); this is where they're split apart (M20 review focus).
func scriptEnv(environ, granted []string) map[string]string {
	env := npmVariables(environ)
	values := map[string]string{}
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok {
			values[k] = v
		}
	}
	for _, name := range granted {
		if v, ok := values[name]; ok && envName.MatchString(name) && !sandbox.Reserved(name) {
			env[name] = v
		}
	}
	return env
}

// innerNpm replaces the settings a nested npm needs that point into
// guardpm's run folder, which isn't in the script's sandbox.
var innerNpm = map[string]string{"npm_config_cache": "/tmp/npm-cache", "npm_config_userconfig": "/dev/null"}

// npmVariables are the npm_* variables npm set for this script (spec D9):
// its lifecycle variables and npm's config. Nothing else of the outer
// sandbox's environment reaches the inner one, and none the inner sandbox
// sets itself (npm_config_proxy points at the script's own forwarder, M19).
func npmVariables(environ []string) map[string]string {
	out := map[string]string{}
	for _, kv := range environ {
		k, v, _ := strings.Cut(kv, "=")
		if own, ok := innerNpm[k]; ok {
			v = own
		}
		if k == "npm_config_script_shell" {
			continue // the shim itself: not in the inner sandbox, where a nested "npm run" would look for it
		}
		if strings.HasPrefix(k, "npm_") && envName.MatchString(k) && !sandbox.Reserved(k) {
			out[k] = v
		}
	}
	return out
}
