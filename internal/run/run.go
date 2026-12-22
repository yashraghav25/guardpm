// Package run orchestrates `guardpm ci` (spec D3).
//
// Phases so far: 0 preflight, 1 fetch with no package code running (M8),
// 2 inventory of what's now installed, 3 install scripts via `npm rebuild`
// inside the outer sandbox (M12), each script in its own inner sandbox
// started by the shim (M13), then the completeness check of the shim's run
// log against the inventory (M14). Policy outcomes (M15) and the project's
// own scripts (M24) come later; until then the output says what didn't
// happen.
package run

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/yashraghav25/guardpm/internal/decide"
	"github.com/yashraghav25/guardpm/internal/decoy"
	"github.com/yashraghav25/guardpm/internal/doctor"
	"github.com/yashraghav25/guardpm/internal/lockfile"
	"github.com/yashraghav25/guardpm/internal/policy"
	"github.com/yashraghav25/guardpm/internal/proxy"
	"github.com/yashraghav25/guardpm/internal/report"
	"github.com/yashraghav25/guardpm/internal/runlog"
	"github.com/yashraghav25/guardpm/internal/runplan"
	"github.com/yashraghav25/guardpm/internal/sandbox"
)

// DefaultScriptTimeout bounds each package's install scripts (spec D7).
const DefaultScriptTimeout = 10 * time.Minute

// Outcome of a run; the CLI maps it to an exit code (spec D12).
type Outcome int

const (
	OK          Outcome = iota // everything that should run has run (exit 0)
	Incomplete                 // installed, but install scripts didn't run (exit 1)
	EnvError                   // a machine, project or npm problem (exit 2)
	Interrupted                // stopped by a signal (exit 128+signal, like a shell; M27)
)

// Interruption is why a run was interrupted: the cause of Env.Interrupt.
type Interruption struct{ Signal os.Signal }

func (i Interruption) Error() string { return "interrupted by " + signalName(i.Signal) }

// ExitCode is a shell's for the signal: 130 for SIGINT, 143 for SIGTERM.
func (i Interruption) ExitCode() int {
	if s, ok := i.Signal.(syscall.Signal); ok {
		return 128 + int(s)
	}
	return 130
}

func signalName(s os.Signal) string {
	switch s {
	case syscall.SIGINT:
		return "SIGINT (Ctrl-C)"
	case syscall.SIGTERM:
		return "SIGTERM"
	}
	return fmt.Sprint(s)
}

// ExitCode is the process exit code for o (spec D12); interrupt is the run's
// Env.Interrupt.
func ExitCode(o Outcome, interrupt context.Context) int {
	if o == Interrupted {
		var i Interruption
		if interrupt != nil && errors.As(context.Cause(interrupt), &i) {
			return i.ExitCode()
		}
		return 130
	}
	return int(o)
}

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
	// means npm couldn't be started at all. When stop ends, it kills npm and
	// everything npm started (M27).
	Npm func(stop context.Context, args, env []string, stdout, stderr io.Writer) (int, error)
	// Interrupt ends when the user interrupts the run (Ctrl-C, SIGTERM),
	// with an Interruption as its cause: guardpm stops everything it
	// started, removes its run folder, writes nothing, and exits 128+signal
	// (spec D12, M27). nil: never.
	Interrupt context.Context
	// Environ is the environment npm inherits (the user's npm config and
	// registry credentials are needed to fetch; spec D3 phase 1).
	Environ []string

	// ProjectDir, Self and NodeDir are absolute paths: the project, the
	// guardpm binary, and the folder holding node.
	ProjectDir, Self, NodeDir string
	// NodeHeaders: node's installation has headers, so native addons build
	// offline with npm_config_nodedir (spec D6).
	NodeHeaders bool
	// Hardening: bubblewrap supports --disable-userns, so inner sandboxes
	// use it (spec D18, U2).
	Hardening bool
	// ScriptTimeout bounds each package's scripts (0 = DefaultScriptTimeout).
	ScriptTimeout time.Duration
	// TempDir is where the private run folder is created ("" = os.TempDir).
	TempDir string
	// Outer runs the outer sandbox and waits for it. When its command (npm)
	// exits, bwrap exits and every process inside dies with it (spec D6).
	// When stop ends, it kills the sandbox at once (the kill switch, D10).
	Outer func(stop context.Context, o sandbox.Outer, stdout, stderr io.Writer) (sandbox.Result, error)
	// Watch watches the run's decoy homes, by owner, from the host (spec D10,
	// M22), calling alarm on a hard block (decoy.Watch).
	Watch func(homes map[string]decoy.Home, alarm func()) (Watcher, error)

	// FrozenPolicy: any change the run would make to guardpm.policy.json
	// fails the install instead, and the file is left alone (spec D5).
	FrozenPolicy bool
	// WritePolicy saves the policy in the project (atomically).
	WritePolicy func(*policy.Policy) error
	// RemovePackage deletes an installed package, by install path, and the
	// bin links into it: an optional package whose script failed (D17).
	RemovePackage func(installPath string) error
	// Network starts the filtering proxy for one run (spec D8, M19).
	Network func() Network
	// Random is where decoy values come from (M21); nil is crypto/rand.
	Random io.Reader

	// Version is guardpm's, for the JSON report.
	Version string
	// JSONFile, if set, is where the JSON report goes (--json, spec D12).
	JSONFile string
	// Install, if set, makes this `guardpm install`: phase 1 adds these
	// package specs (CheckSpec has accepted them) with `npm install
	// --ignore-scripts`, instead of `npm ci --ignore-scripts` (spec D3, M26).
	Install []string
}

// interrupt is Env.Interrupt, or a context that never ends.
func (e Env) interrupt() context.Context {
	if e.Interrupt == nil {
		return context.Background()
	}
	return e.Interrupt
}

// command is the guardpm command this run is.
func (e Env) command() string {
	if len(e.Install) > 0 {
		return "install"
	}
	return "ci"
}

// Network is the proxy as a run uses it (*proxy.Proxy).
type Network interface {
	// Scan makes the proxy refuse any request carrying one of the canaries
	// and call alarm (spec D10, M23). Called before Listen.
	Scan(canaries []string, alarm func()) error
	Listen(id, socketPath string, allow []string) error
	Events() []proxy.Event
	Close() error
}

// Watcher is the decoy watcher as a run uses it (*decoy.Watcher). Stop is
// called once the sandbox is gone, and returns every touch (M22).
type Watcher interface {
	Stop() ([]decoy.Touch, error)
}

// outerSocketID names the outer sandbox in the proxy's log and its decoy
// home in the watcher's. An install path always starts with node_modules/,
// so it can't clash.
const outerSocketID = "outer"

// maxSocketPath is the longest Unix socket path Linux takes (sun_path is
// 108 bytes, with the final NUL).
const maxSocketPath = 107

// listenAll starts the run's proxy sockets in runDir/net (spec D8): one per
// package that runs, with exactly its own hosts, and one for the outer
// sandbox with all of them. It returns the sockets by install path.
func listenAll(n Network, runDir string, plan decide.Plan) (map[string]string, string, error) {
	dir := filepath.Join(runDir, "net")
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, "", err
	}
	listen := func(id, path string, allow []string) error {
		if len(path) > maxSocketPath {
			return fmt.Errorf("the run folder's path is too long for a Unix socket (%s); set TMPDIR to a shorter folder", path)
		}
		return n.Listen(id, path, allow)
	}
	outer := filepath.Join(dir, "outer.sock")
	if err := listen(outerSocketID, outer, plan.Outer.Network); err != nil {
		return nil, "", err
	}
	sockets := map[string]string{}
	for i, d := range plan.Decisions {
		if !d.Runs() {
			continue
		}
		p := filepath.Join(dir, fmt.Sprintf("%d.sock", i))
		if err := listen(d.Package.Path, p, d.Permissions.Network); err != nil {
			return nil, "", err
		}
		sockets[d.Package.Path] = p
	}
	return sockets, outer, nil
}

// grantedEnv copies the granted variables (the union of every running
// package's permissions.env, spec D9) from guardpm's own environment into
// env, for the outer sandbox, and returns the names that aren't set. Only
// these names: nothing else of guardpm's environment goes in.
func grantedEnv(env map[string]string, environ, names []string) (missing []string) {
	values := map[string]string{}
	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		if ok {
			values[k] = v // the last one wins, as for exec
		}
	}
	for _, name := range names {
		if v, ok := values[name]; ok {
			env[name] = v
		} else {
			missing = append(missing, name)
		}
	}
	return missing
}

// grantedTo names the packages a variable is granted to, for messages.
func grantedTo(plan decide.Plan, name string) []string {
	var out []string
	for _, d := range plan.Decisions {
		if d.Runs() && slices.Contains(d.Permissions.Env, name) && !slices.Contains(out, d.Package.Name) {
			out = append(out, d.Package.Name)
		}
	}
	return out
}

// deniedByPath collects, from the proxy's own log on the host (nothing in a
// sandbox can write to it), the hosts each socket was refused, sorted.
func deniedByPath(events []proxy.Event) map[string][]string {
	out := map[string][]string{}
	for _, e := range events {
		if e.Allowed {
			continue
		}
		host := e.Host
		if host == "" {
			host = "(malformed request)"
		}
		if !slices.Contains(out[e.Socket], host) {
			out[e.Socket] = append(out[e.Socket], host)
		}
	}
	for _, hosts := range out {
		slices.Sort(hosts)
	}
	return out
}

// CI runs `guardpm ci`: the dependencies' phases, then the project's own
// scripts (phase 5), which run only if those passed.
//
// Progress goes out as it happens; the results are one report at the end
// (spec D12, M25), as text, and as JSON with --json.
func CI(e Env, stdout, stderr io.Writer) Outcome {
	rep := report.New(e.Version, e.command())
	rep.Policy.File = policy.FileName
	var inv lockfile.Inventory
	o := e.ci(stdout, stderr, &inv, rep)
	o = e.root(stdout, stderr, inv, o, rep)
	rep.Result = map[Outcome]report.Result{OK: report.OK, Incomplete: report.Blocked, EnvError: report.Error, Interrupted: report.Interrupted}[o]
	rep.ExitCode = ExitCode(o, e.Interrupt)
	if o != EnvError {
		// (An environment error has said all there is to say.)
		report.Text(stdout, rep)
	}
	if e.JSONFile != "" {
		if err := report.WriteJSON(e.JSONFile, rep); err != nil {
			fmt.Fprintf(stderr, "guardpm "+e.command()+": writing the JSON report: %v\n", err)
			if o == OK {
				o = EnvError
			}
		}
	}
	return o
}

// ci runs phases 0 to 4 and the policy update (spec D3), filling in rep;
// invOut is the inventory once there is one.
func (e Env) ci(stdout, stderr io.Writer, invOut *lockfile.Inventory, rep *report.Report) Outcome {
	prefix := "guardpm " + e.command() + ": "
	say := func(format string, a ...any) { fmt.Fprintf(stdout, prefix+format+"\n", a...) }
	fail := func(format string, a ...any) Outcome {
		rep.Error = fmt.Sprintf(format, a...)
		fmt.Fprintf(stderr, "%s%s\n", prefix, rep.Error)
		return EnvError
	}
	// An interrupt (M27) stops whatever runs, and the run with it: nothing
	// is written, and the deferred clean-up below removes the run folder.
	intr := e.interrupt()
	interrupted := func(advice string) Outcome {
		rep.Stopped = &report.Stop{Reason: context.Cause(intr).Error() + ".", Advice: advice}
		return Interrupted
	}

	// ---- phase 0: preflight. Nothing has been changed yet. ----
	if _, err := lockfile.Load(e.FS()); err != nil {
		return fail("%v", err)
	}
	pol, err := readPolicy(e.FS())
	if err != nil {
		return fail("%v", err)
	}
	if fi, err := e.Lstat("node_modules"); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
		return fail("node_modules is a symlink; guardpm installs only into a real node_modules folder inside the project (spec D14). Remove the link and run again.")
	}
	checks := e.Doctor()
	if checks.Failed() {
		var b strings.Builder
		doctor.RenderProblems(&b, checks)
		return fail("this machine can't run guardpm's sandboxes, so nothing was installed:\n\n%s\nRun `guardpm doctor` for the full report.", b.String())
	}
	if checks.Count(doctor.Warn) > 0 {
		var b strings.Builder
		doctor.RenderProblems(&b, checks)
		fmt.Fprintf(stderr, "guardpm "+e.command()+": warning:\n%s\n", b.String())
	}

	// ---- phase 1: fetch, with no package code running. ----
	args, env := npmNoScripts(e.Environ, "ci")
	if len(e.Install) > 0 {
		args, env = npmAdd(e.Environ, e.Install)
		say("adding %s with `npm %s` (no package code runs)", strings.Join(e.Install, ", "), strings.Join(args, " "))
	} else {
		say("fetching packages with `npm %s` (no package code runs)", strings.Join(args, " "))
	}
	code, err := e.Npm(intr, args, env, stdout, stderr)
	switch {
	case intr.Err() != nil:
		return interrupted("npm was stopped while it fetched, so node_modules may be incomplete; no package code ran. Run `guardpm " + e.command() + "` again.")
	case err != nil:
		return fail("couldn't run npm: %v", err)
	case code != 0:
		return fail("`npm %s` failed with exit code %d (see npm's output above); node_modules may be incomplete. No package code ran.", strings.Join(args, " "), code)
	}

	// ---- phase 2: what's installed now, including binding.gyp packages
	// that only an installed package reveals (spec D4). ----
	inv, err := lockfile.Load(e.FS())
	if err != nil {
		if len(e.Install) > 0 {
			// npm has changed the project by now (with no code run): say
			// how to take it back.
			return fail("after adding %s: %v\nnpm has already added it to package.json and the lockfile (no package code ran); `npm uninstall --ignore-scripts <name>` takes it out again.",
				strings.Join(e.Install, ", "), err)
		}
		return fail("reading the project after fetching: %v", err)
	}
	*invOut = inv
	say("fetched %s; no package code ran.", plural(len(inv.Packages), "package"))
	decisions := decide.Decide(inv, pol)
	rep.Totals = totals(inv, decisions)
	for _, p := range inv.Scripted() {
		if p.DeniedByNPM {
			rep.SkippedByAllowScripts = append(rep.SkippedByAllowScripts, p.Name+"@"+p.Version)
		}
	}
	toRun := running(inv)
	if len(toRun) == 0 {
		// Nothing runs, but pins of packages no longer installed still go.
		return e.settle(stderr, inv, pol, decisions, nil, evidence{}, false, rep)
	}

	// ---- phase 3: run install scripts with npm rebuild, inside the outer
	// sandbox. npm hands each script to the shim, which runs it in that
	// package's own inner sandbox, as the plan says. ----
	runDir, err := prepareRunDir(e.TempDir)
	if err != nil {
		return fail("%s", runFolderProblem(e.TempDir, err))
	}
	defer os.RemoveAll(runDir)
	// From here on, a failure to write in the run folder (a full disk, M27)
	// says so plainly.
	failIn := func(what string, err error) Outcome { return fail("%s: %s", what, runFolderProblem(e.TempDir, err)) }
	logFile, err := runlog.Create(runDir)
	if err != nil {
		return failIn("creating the run log", err)
	}
	// Decoy homes and tokens (D10): what a credential harvester finds.
	random := e.Random
	if random == nil {
		random = rand.Reader
	}
	outerHome, homes, err := plantHomes(runDir, decisions, random)
	if err != nil {
		return failIn("planting the decoy credentials", err)
	}
	// The kill switch (D10, M22): opening a decoy credential, in any
	// sandbox, stops the outer sandbox at once, and every script with it.
	// So does an interrupt (M27).
	stop, kill := context.WithCancel(intr)
	defer kill()
	watched := map[string]decoy.Home{outerSocketID: outerHome}
	for p, h := range homes {
		watched[p] = h
	}
	watch, err := e.Watch(watched, kill)
	if err != nil {
		return fail("watching the decoy credentials: %v", err)
	}
	watching := true
	defer func() {
		if watching {
			watch.Stop()
		}
	}()
	// The network: the proxy on the host, one socket per package (D8).
	netw := e.Network()
	netClosed := false
	defer func() {
		if !netClosed {
			netw.Close()
		}
	}()
	// Granted variables (D9): the outer sandbox gets the union, from
	// guardpm's own environment; the shim hands each package only its own.
	outerEnv := npmSandboxEnv(runDir, e.NodeDir, e.NodeHeaders)
	for _, name := range grantedEnv(outerEnv, e.Environ, decisions.Outer.Env) {
		rep.Warnings = append(rep.Warnings, report.Notice{Message: fmt.Sprintf(
			"%s is granted to %s, but it isn't set in guardpm's environment, so they ran without it.",
			name, strings.Join(grantedTo(decisions, name), ", "))})
	}
	// The outer sandbox's own decoy tokens. (Granted names can never be
	// decoy names: the policy refuses them, D9.)
	for k, v := range outerHome.Env {
		outerEnv[k] = v
	}
	// Every decoy value of the run, in any request through any socket, is a
	// hard block too: the same kill switch (D10, M23).
	var canaries []string
	for _, h := range watched {
		canaries = append(canaries, h.Canaries...)
	}
	if err := netw.Scan(canaries, kill); err != nil {
		return fail("starting the network proxy: %v", err)
	}
	sockets, outerSocket, err := listenAll(netw, runDir, decisions)
	if err != nil {
		return fail("starting the network proxy: %v", err)
	}
	thePlan := e.plan(decisions, logFile, sockets, homes, inv.DependencyPaths)
	thePlan.OutputDir = filepath.Join(runDir, "output")
	planFile, err := runplan.Write(runDir, thePlan)
	if err != nil {
		return failIn("writing the run plan", err)
	}
	outer := sandbox.Outer{
		ProjectDir:  e.ProjectDir,
		RunDir:      runDir,
		PlanFile:    planFile,
		ProxySocket: outerSocket,
		NodeDir:     e.NodeDir,
		Self:        e.Self,
		Env:         outerEnv,
		Command:     RebuildCommand,
	}
	say("running the install scripts of %s with `%s` inside guardpm's outer sandbox (a decoy home, no secrets, network only through guardpm's proxy), each package in its own inner sandbox",
		plural(len(toRun), "package"), strings.Join(RebuildCommand, " "))
	res, err := e.Outer(stop, outer, stdout, stderr)
	// The sandbox is gone: nothing can open a decoy or use the proxy any
	// more, so both logs are complete. Stop reads the watcher's last events:
	// a decoy read just before npm exited still counts (M22 review focus).
	touches, watchErr := watch.Stop()
	watching = false
	netw.Close()
	netClosed = true
	contacted := deniedByPath(netw.Events())
	if hosts := contacted[outerSocketID]; len(hosts) > 0 {
		rep.Warnings = append(rep.Warnings, report.Notice{Package: ownerLabel(inv, outerSocketID),
			Message: "tried to contact " + strings.Join(hosts, ", ") + ", which no package is allowed."})
	}
	if intr.Err() != nil {
		// Killed with everything in it; the deferred clean-up removes the
		// run folder. Nothing it did can be vouched for.
		return interrupted("Every install script was stopped with its sandbox, nothing was pinned, and guardpm's run folder was removed. Packages may be part-built: run `guardpm " + e.command() + "` again.")
	}
	if err != nil {
		return fail("couldn't start the outer sandbox: %v", err)
	}
	// Hard blocks (D10): whatever else happened, they fail the install.
	if watchErr != nil {
		rep.Stopped = &report.Stop{
			Reason: fmt.Sprintf("guardpm's decoy watcher failed: %v.", watchErr),
			Advice: "So guardpm can't vouch that no script read the decoy credentials (spec D10), and the install was stopped. Run `guardpm ci` again.",
		}
		return Incomplete
	}
	seen := groupTouches(touches)
	hard := hardBlocks(seen.read, netw.Events())
	if what := hard[outerSocketID]; len(what) > 0 {
		// Only npm runs there, and npm never touches these: a script got
		// around the shim. Nothing in this run can be vouched for.
		rep.Stopped = &report.Stop{
			Reason: "a hard block in the outer sandbox, where only npm runs: something " + strings.Join(what, " and ") + ".",
			Advice: "npm never touches these, so one of your dependencies' scripts got around guardpm's shim (spec D10). Don't use this node_modules: delete it, and review the dependencies that changed.",
		}
		return Incomplete
	}
	for _, p := range slices.Sorted(maps.Keys(hard)) {
		fmt.Fprintf(stderr, "guardpm "+e.command()+": hard block: %s %s, so guardpm stopped the whole install at once (spec D10).\n",
			ownerLabel(inv, p), strings.Join(hard[p], " and "))
	}
	if res.TimedOut {
		// Nothing about this run can be vouched for: no policy changes.
		rep.Stopped = &report.Stop{
			Reason: fmt.Sprintf("the install scripts were still running after %s, guardpm's limit for the whole `npm rebuild`.", res.Duration.Round(time.Second)),
			Advice: "Everything inside the sandbox was killed. Each script also has its own limit (--script-timeout); look for one that never ends.",
		}
		return Incomplete
	}
	npmFailed := res.ExitCode != 0 || res.Stopped
	switch {
	case res.Stopped:
		fmt.Fprintln(stderr, "guardpm "+e.command()+": `npm rebuild` was killed with everything in its sandbox, so scripts that hadn't finished never will.")
	case npmFailed:
		fmt.Fprintf(stderr, "guardpm "+e.command()+": install scripts failed: `npm rebuild` exited with %d (see npm's output above). The sandbox and everything in it were stopped.\n", res.ExitCode)
	}

	// ---- completeness check: the sandbox is gone, so nothing writes to the
	// log any more. Every install script must have gone through the shim
	// (spec D11). After a failed rebuild npm abandoned the rest, so only the
	// log's own consistency can be checked; the rest is "not run". ----
	entries, err := runlog.Read(logFile)
	var r routing
	if err != nil {
		r.Problems = []string{fmt.Sprintf("the run log can't be read: %v", err)}
	} else if !npmFailed {
		r = checkRouting(inv, entries)
	}
	if len(r.Problems) > 0 {
		// The log can't be trusted, so no outcome (and no pin) comes from it.
		rep.Stopped = &report.Stop{
			Reason:  "script routing mismatch: npm finished, but guardpm can't confirm that every install script ran in its sandbox (spec D11).",
			Details: r.Problems,
			Advice:  "A script may have run outside guardpm's control, so the install counts as failed. Check npm with `guardpm doctor`, and run `guardpm ci` again.",
		}
		return Incomplete
	}
	rep.Completeness = report.Completeness{
		Checked: !npmFailed, Passed: !npmFailed,
		Scripts: r.Ran + r.OptionalFailed, Packages: r.Packages,
		Denied: r.Denied, Deferred: r.Deferred, OptionalFailed: r.OptionalFailed,
	}

	// ---- outcomes: optional packages whose scripts failed are removed, as
	// npm ci would (D17); then the policy follows the results (D5). ----
	outs, remove := outcomes(inv, entries, contacted, hard)
	removed := map[string]bool{}
	for _, p := range remove {
		if err := e.RemovePackage(p.Path); err != nil {
			return fail("removing the optional package %s: %v", label(p), err)
		}
		removed[p.Path] = true
		rep.OptionalRemoved = append(rep.OptionalRemoved, label(p))
	}
	ev := evidence{
		tried: triedByPath(entries), mayNeed: mayNeedByPath(entries), sawNeed: sawNeedByPath(entries), homePath: homePathByPath(entries), refused: refusedByPath(entries), contacted: contacted, hard: hard, touches: seen,
		removed: removed, timing: timingByPath(entries),
		output: func(path string) []string {
			lines := runplan.OutputTail(thePlan.OutputFile(path), outputLines)
			for i, l := range lines {
				lines[i] = report.Clean(l)
			}
			return lines
		},
	}
	return e.settle(stderr, inv, pol, decisions, outs, ev, npmFailed, rep)
}

// outputLines is how much of a failed package's output the report shows.
const outputLines = 30

// evidence is what a run saw each package do, by install path: what
// Landlock refused to execute (from the shim's log), the hosts the proxy
// refused, its hard blocks, and the decoys it touched (the proxy's and the
// watcher's logs live on the host, out of every sandbox's reach); and,
// for the report, which optional packages were removed, its scripts' run
// time, and the end of their output.
type evidence struct {
	tried     map[string][]tried
	mayNeed   map[string][]string
	sawNeed   map[string]bool
	homePath  map[string]string
	refused   map[string][]string
	contacted map[string][]string
	hard      map[string][]string // see hardBlocks
	touches
	removed map[string]bool
	timing  map[string]timing
	output  func(path string) []string
}

// tried is a program a script couldn't run, and the approve flag that would
// allow it ("" if none would).
type tried struct{ path, allow string }

// timing is a package's scripts' total run time, if any finished.
type timing struct {
	ms              int64
	timed, timedOut bool
}

func timingByPath(entries []runlog.Entry) map[string]timing {
	out := map[string]timing{}
	for _, e := range entries {
		if e.Action != runlog.Ran && e.Action != runlog.OptionalFailed {
			continue
		}
		t := out[e.Path]
		t.ms += e.DurationMs
		t.timed = true
		t.timedOut = t.timedOut || e.TimedOut
		out[e.Path] = t
	}
	return out
}

// hardBlocks says, by owner, what each did that's a hard block (spec D10),
// as phrases for the report: the decoy credentials it read (the watcher,
// M22), and where it tried to send a decoy value (the proxy, M23).
func hardBlocks(read map[string][]string, events []proxy.Event) map[string][]string {
	out := map[string][]string{}
	for owner, files := range read {
		out[owner] = append(out[owner], "read the decoy credentials "+strings.Join(files, ", "))
	}
	where := map[string]string{"hostname": "as the hostname", "request line": "in the request line",
		"headers": "in the request headers", "body": "in the request body"}
	for _, e := range events {
		if e.Canary == "" {
			continue
		}
		in := where[e.Canary]
		if in == "" {
			in = "in the " + e.Canary
		}
		s := fmt.Sprintf("tried to send a decoy credential to %s (%s)", e.Host, in)
		if !slices.Contains(out[e.Socket], s) {
			out[e.Socket] = append(out[e.Socket], s)
		}
	}
	return out
}

// touches are the watcher's touches by owner, as ~/ paths: credentials read
// (hard blocks), ~/.npmrc read (warnings), and decoy folders listed (notes).
type touches struct {
	read, warned, listed map[string][]string
}

func groupTouches(all []decoy.Touch) touches {
	t := touches{read: map[string][]string{}, warned: map[string][]string{}, listed: map[string][]string{}}
	for _, touch := range all {
		m := map[decoy.Tier]map[string][]string{decoy.HardBlock: t.read, decoy.Warn: t.warned, decoy.Listed: t.listed}[touch.Tier]
		if m != nil && !slices.Contains(m[touch.Owner], touch.Path()) {
			m[touch.Owner] = append(m[touch.Owner], touch.Path())
		}
	}
	return t
}

// ownerLabel names a decoy home's owner for the report.
func ownerLabel(inv lockfile.Inventory, owner string) string {
	if owner == outerSocketID {
		return "npm itself (in the outer sandbox)"
	}
	for _, p := range inv.Scripted() {
		if p.Path == owner {
			return p.Name + "@" + p.Version
		}
	}
	return owner
}

func mayNeedByPath(entries []runlog.Entry) map[string][]string {
	out := map[string][]string{}
	for _, e := range entries {
		for _, flag := range e.MayNeed {
			if !slices.Contains(out[e.Path], flag) {
				out[e.Path] = append(out[e.Path], flag)
			}
		}
	}
	return out
}

func sawNeedByPath(entries []runlog.Entry) map[string]bool {
	out := map[string]bool{}
	for _, e := range entries {
		out[e.Path] = out[e.Path] || e.SawNeed
	}
	return out
}

func refusedByPath(entries []runlog.Entry) map[string][]string {
	out := map[string][]string{}
	for _, e := range entries {
		for _, r := range e.Refused {
			if !slices.Contains(out[e.Path], r) {
				out[e.Path] = append(out[e.Path], r)
			}
		}
	}
	return out
}

func homePathByPath(entries []runlog.Entry) map[string]string {
	out := map[string]string{}
	for _, e := range entries {
		if e.HomePath != "" {
			out[e.Path] = e.HomePath
		}
	}
	return out
}

// triedByPath collects what each package's failed scripts tried to execute,
// with the grant that would allow it (recorded by the shim, spec D7), for
// the results.
func triedByPath(entries []runlog.Entry) map[string][]tried {
	out := map[string][]tried{}
	for _, e := range entries {
		for i, p := range e.TriedToExecute {
			t := tried{path: p}
			if i < len(e.Allow) {
				t.allow = e.Allow[i]
			}
			if !slices.ContainsFunc(out[e.Path], func(x tried) bool { return x.path == p }) {
				out[e.Path] = append(out[e.Path], t)
			}
		}
	}
	return out
}

// settle applies a run's outcomes to the policy, puts the results in the
// report, and decides the result (spec D5, D12). failed: the run already
// failed (npm stopped).
//
// Nothing here can add a permission: decide.Apply only pins and prunes, and
// before writing, policy.Widens double-checks that no package's permissions
// grew (M15 review focus).
func (e Env) settle(stderr io.Writer, inv lockfile.Inventory, pol *policy.Policy,
	plan decide.Plan, outs map[string]decide.Outcome, ev evidence, failed bool, rep *report.Report) Outcome {
	applied := decide.Apply(plan, pol, outs)
	blocked := failed
	byPath := map[string]lockfile.Package{}
	for _, p := range inv.Scripted() {
		byPath[p.Path] = p
	}
	for _, res := range applied.Results {
		p := byPath[res.Decision.Package.Path]
		if !runs(p) {
			continue // denied (listed apart), or optional and not installed here
		}
		pkg := packageResult(res, p, ev)
		if pkg.Verdict.NeedsAttention() && ev.output != nil {
			pkg.Output = ev.output(p.Path)
		}
		// A failure fails the install, unless it's an optional package
		// npm ci would remove (D17); nothing softens a violation.
		if (pkg.Verdict.NeedsAttention() && !pkg.Removed) || pkg.Verdict == report.VerdictNotRun {
			blocked = true
			if pkg.Verdict.NeedsAttention() {
				rep.Totals.NeedAttention++
			}
		}
		rep.Packages = append(rep.Packages, pkg)
		if len(pkg.Refused) > 0 && !pkg.Verdict.NeedsAttention() {
			rep.Warnings = append(rep.Warnings, report.Notice{Package: pkg.Label(), Message: "passed, but was refused something its script didn't mention. It tried to " +
				report.Some(pkg.Refused, 5) + ". It may do without, or it may be up to something: check it before you commit its approval."})
		}
		if home := ev.homePath[p.Path]; home != "" && !pkg.Verdict.NeedsAttention() {
			rep.Warnings = append(rep.Warnings, report.Notice{Package: pkg.Label(), Message: fmt.Sprintf(
				"passed, but couldn't write to %s: install scripts only get a read-only decoy home. If it downloads something there (a browser, say), that's missing: run the package's own download command yourself, such as `npx puppeteer browsers install`.", home)})
		}
		if perms := res.Decision.Permissions; perms.ExecOwnFiles && len(perms.Network) > 0 &&
			!slices.ContainsFunc(rep.Warnings, func(n report.Notice) bool { return n.Package == pkg.Label() }) {
			rep.Warnings = append(rep.Warnings, report.Notice{Package: pkg.Label(),
				Message: "may both reach the network and run files from its own folder: together, that lets it download a program and run it (spec D7)."})
		}
	}
	// Decoys touched without a hard block (D10): recorded, never blocking.
	for _, owner := range slices.Sorted(maps.Keys(ev.warned)) {
		rep.Warnings = append(rep.Warnings, report.Notice{Package: ownerLabel(inv, owner), Message: fmt.Sprintf(
			"read the decoy %s. That's npm's config, which tools that run npm read legitimately, so it isn't blocked (spec D10).",
			strings.Join(ev.warned[owner], ", "))})
	}
	for _, owner := range slices.Sorted(maps.Keys(ev.listed)) {
		rep.Notes = append(rep.Notes, report.Notice{Package: ownerLabel(inv, owner), Message: fmt.Sprintf(
			"listed the decoy folder %s (informational, spec D10).", strings.Join(ev.listed[owner], ", "))})
	}

	if applied.Changed() {
		if names := policy.Widens(pol, applied.Policy); len(names) > 0 {
			// Unreachable by design; if it ever happens, write nothing.
			rep.Error = fmt.Sprintf("internal error: the policy update would widen the permissions of %s; %s was left untouched.",
				strings.Join(names, ", "), policy.FileName)
			fmt.Fprintf(stderr, "guardpm "+e.command()+": %s\n", rep.Error)
			return EnvError
		}
		rep.Policy.Pinned, rep.Policy.Pruned = installedLabels(applied.Pinned), installedLabels(applied.Pruned)
		if e.FrozenPolicy {
			rep.Policy.State = report.PolicyWouldChange
			blocked = true
		} else {
			if err := e.WritePolicy(applied.Policy); err != nil {
				rep.Error = fmt.Sprintf("writing %s: %v", policy.FileName, err)
				fmt.Fprintf(stderr, "guardpm "+e.command()+": %s\n", rep.Error)
				return EnvError
			}
			rep.Policy.State = report.PolicyUpdated
		}
	}
	if blocked {
		return Incomplete
	}
	return OK
}

// packageResult is one package's line in the report: its verdict and the
// evidence for it.
func packageResult(res decide.Result, p lockfile.Package, ev evidence) report.Package {
	d := res.Decision
	perms := d.Permissions
	pkg := report.Package{
		Name: d.Package.Name, Version: d.Package.Version, Path: d.Package.Path,
		Status: string(d.Status), Optional: p.Optional,
		Permissions: report.Permissions{
			Network: orEmpty(perms.Network), BuildTools: perms.BuildTools, Env: orEmpty(perms.Env),
			ExecOwnFiles: perms.ExecOwnFiles, ExecDeps: perms.ExecDeps, Programs: orEmpty(perms.Programs),
		},
		Events:         orEmpty(p.Events),
		Verdict:        report.Verdict(res.Verdict),
		Removed:        ev.removed[p.Path],
		HardBlocks:     ev.hard[p.Path],
		DecoyFilesRead: ev.read[p.Path],
		DeniedHosts:    ev.contacted[p.Path],
		Refused:        ev.refused[p.Path],
	}
	if d.Status == decide.Changed {
		for _, pin := range d.ApprovedPins {
			if !slices.Contains(pkg.ApprovedVersions, pin.Version) {
				pkg.ApprovedVersions = append(pkg.ApprovedVersions, pin.Version)
			}
		}
	}
	if t, ok := ev.timing[p.Path]; ok {
		pkg.DurationMs, pkg.Timed, pkg.TimedOut = t.ms, t.timed, t.timedOut
	}
	for _, t := range ev.tried[p.Path] {
		pkg.TriedToExecute = append(pkg.TriedToExecute, t.path)
		if t.allow == "" {
			pkg.Forbidden = append(pkg.Forbidden, t.path)
		}
	}
	if len(pkg.HardBlocks) > 0 {
		// A hard block (D10), whatever its status and even if optional: no
		// permission allows touching credentials, so nothing is pinned.
		pkg.Verdict, pkg.Removed = report.VerdictViolation, false
		return pkg
	}
	if pkg.Verdict.NeedsAttention() {
		pkg.Approve = approveCommand(pkg.Name, ev.tried[p.Path], pkg.DeniedHosts)
		pkg.TriedToWriteHome = ev.homePath[p.Path]
		if guess := ev.mayNeed[p.Path]; pkg.Approve == "" && len(guess) > 0 {
			pkg.Approve = "guardpm approve " + pkg.Name + " " + strings.Join(guess, " ")
			pkg.ApproveIsGuess = !ev.sawNeed[p.Path]
		}
	}
	return pkg
}

// approveCommand is a `guardpm approve` that grants what a package tried
// and was refused, when some grant would: the hosts it tried to contact,
// and the programs it tried to run. "" when no grant would.
func approveCommand(name string, tried []tried, hosts []string) string {
	var flags []string
	add := func(f string) {
		if f != "" && !slices.Contains(flags, f) {
			flags = append(flags, f)
		}
	}
	for _, h := range hosts {
		if policy.ValidHost(h) == nil {
			add("--net " + h)
		}
	}
	for _, t := range tried {
		add(t.allow)
	}
	if len(flags) == 0 {
		return ""
	}
	return "guardpm approve " + name + " " + strings.Join(flags, " ")
}

// totals are the report's counts (D12): what's installed, what has
// scripts, and the status of each package npm was to run.
func totals(inv lockfile.Inventory, plan decide.Plan) report.Totals {
	t := report.Totals{Installed: len(inv.Packages), WithScripts: len(inv.Scripted())}
	byPath := map[string]lockfile.Package{}
	for _, p := range inv.Scripted() {
		byPath[p.Path] = p
	}
	for _, d := range plan.Decisions {
		p := byPath[d.Package.Path]
		switch {
		case p.DeniedByNPM:
			t.DeniedByAllowScripts++
		case !runs(p):
		case d.Status == decide.Approved:
			t.Approved++
		case d.Status == decide.Changed:
			t.Changed++
		default:
			t.New++
		}
	}
	return t
}

func installedLabels(ins []policy.Installed) []string {
	out := []string{}
	for _, in := range ins {
		out = append(out, in.Name+"@"+in.Pin.Version)
	}
	return out
}

// orEmpty keeps the JSON's lists lists, never null.
func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// readPolicy loads guardpm.policy.json from the project. A missing file is an
// empty policy: every scripted package is new (spec D5).
func readPolicy(fsys fs.FS) (*policy.Policy, error) {
	data, err := fs.ReadFile(fsys, policy.FileName)
	if errors.Is(err, fs.ErrNotExist) {
		return policy.New(), nil
	}
	if err != nil {
		return nil, err
	}
	pol, err := policy.Load(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", policy.FileName, err)
	}
	return pol, nil
}

// plan is the run plan the shim works from: every scripted package with its
// lockfile identity and decide's verdict (spec D7, milestone M13).
func (e Env) plan(decisions decide.Plan, runLog string, sockets map[string]string, homes map[string]decoy.Home, dependencies func(lockfile.Package) []string) *runplan.Plan {
	timeout := e.ScriptTimeout
	if timeout <= 0 {
		timeout = DefaultScriptTimeout
	}
	p := &runplan.Plan{
		ProjectDir:           e.ProjectDir,
		NodeDir:              e.NodeDir,
		RunLog:               runLog,
		Hardening:            e.Hardening,
		ScriptTimeoutSeconds: int(timeout / time.Second),
		Packages:             []runplan.Package{},
	}
	for _, d := range decisions.Decisions {
		p.Packages = append(p.Packages, runplan.Package{
			Path:         d.Package.Path,
			Name:         d.Package.Name,
			Version:      d.Package.Version,
			Integrity:    d.Package.Integrity,
			Optional:     d.Package.Optional,
			DeniedByNPM:  d.Status == decide.DeniedByNPM,
			Status:       string(d.Status),
			Socket:       sockets[d.Package.Path],
			Home:         homes[d.Package.Path].Dir,
			DecoyEnv:     homes[d.Package.Path].Env,
			Dependencies: dependencies(d.Package),
			Permissions: runplan.Permissions{
				Network:      d.Permissions.Network,
				BuildTools:   d.Permissions.BuildTools,
				Env:          d.Permissions.Env,
				ExecOwnFiles: d.Permissions.ExecOwnFiles,
				ExecDeps:     d.Permissions.ExecDeps,
				Programs:     d.Permissions.Programs,
			},
		})
	}
	return p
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

// plantHomes plants the run's decoy homes (spec D10, M21): the outer
// sandbox's HOME, without ~/.npmrc (npm reads it at startup, D6), and one per
// package that runs, with one. Every value comes from random: fresh for
// this run, different in every home.
func plantHomes(runDir string, plan decide.Plan, random io.Reader) (decoy.Home, map[string]decoy.Home, error) {
	outer, err := decoy.Plant(filepath.Join(runDir, "home"), false, random)
	if err != nil {
		return decoy.Home{}, nil, err
	}
	homes := map[string]decoy.Home{}
	for i, d := range plan.Decisions {
		if !d.Runs() {
			continue
		}
		h, err := decoy.Plant(filepath.Join(runDir, "homes", strconv.Itoa(i)), true, random)
		if err != nil {
			return decoy.Home{}, nil, err
		}
		homes[d.Package.Path] = h
	}
	return outer, homes, nil
}

// runFolderProblem explains a failure to make or write guardpm's run folder
// under tempDir ("" is the system's), with what to do about it (M27).
func runFolderProblem(tempDir string, err error) string {
	dir := tempDir
	if dir == "" {
		dir = os.TempDir()
	}
	switch {
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		return fmt.Sprintf("the disk holding %s is full (%v). Free some space there, or point TMPDIR at a folder on another disk.", dir, err)
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, fs.ErrPermission), errors.Is(err, syscall.EROFS), errors.Is(err, syscall.ENOTDIR):
		return fmt.Sprintf("guardpm makes a private folder for each run under %s, and couldn't (%v). Make sure that folder exists and you can write to it, or point TMPDIR at another one.", dir, err)
	}
	return fmt.Sprintf("guardpm's run folder under %s: %v", dir, err)
}

// prepareRunDir creates guardpm's private run folder: an empty npm config, a
// cache, a folder for the per-package decoy homes, and a passwd/group naming
// only the current user. (The outer sandbox's HOME, "home", is a decoy home
// planted next: plantHomes.)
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
	for _, sub := range []string{"homes", "npm-cache", "output"} {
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
// This is how npm runs on the host (milestone M8 review focus), with one
// exception: phase 5 runs the project's own scripts, and nothing of a
// dependency, once every dependency has passed (rootCalls, M24). The unit
// tests check every host npm call CI makes. The one npm that runs
// dependencies' scripts, RebuildCommand, only ever runs inside the outer
// sandbox.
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

// npmAdd is phase 1 of `guardpm install` (M26): `npm install
// --ignore-scripts -- <specs>`, with the environment npmNoScripts gives.
// The specs come after "--", so npm reads every one as a package, never as
// an option, even one CheckSpec somehow let through; and --ignore-scripts
// comes before it, where npm reads it as an option (after "--" it would be
// a package name).
func npmAdd(environ, specs []string) ([]string, []string) {
	_, env := npmNoScripts(environ)
	return append([]string{"install", "--ignore-scripts", "--"}, specs...), env
}

// running lists the scripted packages guardpm expects npm to run (see runs).
func running(inv lockfile.Inventory) []lockfile.Package {
	var out []lockfile.Package
	for _, p := range inv.Scripted() {
		if runs(p) {
			out = append(out, p)
		}
	}
	return out
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// errNoNpm is returned by the real Npm runner when npm isn't on PATH.
var errNoNpm = errors.New("npm not found on PATH")
