package cli

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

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
// a time limit, and nothing left running when it ends.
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

	id := plan.Identify(wd, os.Getenv)
	event := os.Getenv("npm_lifecycle_event")
	switch id.Action {
	case runplan.Refuse:
		return refuse("%s", id.Reason)
	case runplan.DeferRoot:
		fmt.Fprintf(stderr, "guardpm: deferring your project's own %q script: it runs after the dependencies (milestone M24)\n", event)
		return ExitOK
	case runplan.SkipDenied:
		fmt.Fprintf(stderr, "guardpm: skipping %s@%s %s: your package.json allowScripts denies it (spec D16)\n", id.Package.Name, id.Package.Version, event)
		return ExitOK
	}

	// This binary, for the inner sandbox's __exec helper. Inside the outer
	// sandbox that's sandbox.InsideSelf.
	self, err := os.Executable()
	if err == nil {
		self, err = filepath.EvalSymlinks(self)
	}
	if err != nil {
		return refuse("finding guardpm's own binary: %v", err)
	}
	in := sandbox.Inner{
		NodeModules: filepath.Join(plan.ProjectDir, "node_modules"),
		PackageDir:  wd,
		NodeDir:     plan.NodeDir,
		Self:        self,
		Hardening:   plan.Hardening,
		Env:         npmVariables(os.Environ()),
		Path:        os.Getenv("PATH"), // npm's, for this script (see sandbox.Inner.Path)
		Command:     []string{sandbox.InsideSelf, "__exec", "--", "/bin/sh", "-c", script},
	}
	bwargs, err := in.Args()
	if err != nil {
		return refuse("%v", err)
	}
	bwrap, err := exec.LookPath("bwrap")
	if err != nil {
		return refuse("bubblewrap isn't available inside the outer sandbox: %v", err)
	}
	timeout := time.Duration(plan.ScriptTimeoutSeconds) * time.Second
	res, err := sandbox.Run(bwrap, bwargs, timeout, stdout, stderr)
	switch {
	case err != nil:
		return refuse("starting %s@%s's sandbox: %v", id.Package.Name, id.Package.Version, err)
	case res.TimedOut:
		fmt.Fprintf(stderr, "guardpm: %s@%s %s was stopped after %s (its time limit); everything it started was killed\n",
			id.Package.Name, id.Package.Version, event, timeout)
		return timeoutExit
	}
	return res.ExitCode
}

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// npmVariables are the npm_* variables npm set for this script (spec D9):
// its lifecycle variables and npm's config. Nothing else of the outer
// sandbox's environment reaches the inner one.
func npmVariables(environ []string) map[string]string {
	out := map[string]string{}
	for _, kv := range environ {
		k, v, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(k, "npm_") && envName.MatchString(k) {
			out[k] = v
		}
	}
	return out
}
