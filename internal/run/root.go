package run

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"

	"github.com/yashraghav25/guardpm/internal/lockfile"
	"github.com/yashraghav25/guardpm/internal/report"
)

// Phase 5 (spec D3, milestone M24): the project's own lifecycle scripts,
// run on the host, OUTSIDE the sandbox, as npm ci would run them: only once
// every dependency has passed, and in npm ci's order.

// rootCall is one host npm call that runs some of the project's own scripts.
type rootCall struct {
	args   []string
	events []string // the scripts it runs, in order
}

// trios are the events `npm run-script` runs with their pre and post hooks
// in npm ci's own order (checked against npm 11 in M24).
var trios = map[string]string{
	"preinstall": "install", "install": "install", "postinstall": "install",
	"preprepare": "prepare", "prepare": "prepare", "postprepare": "prepare",
}

// rootCalls plans the npm calls that run events (inv.RootScripts, in npm
// ci's order) exactly as npm ci would. `npm run-script X` runs preX, X and
// postX; npm ci runs the root's preinstall, install, postinstall, prepublish,
// preprepare, prepare and postprepare, and no other hooks. So:
//   - `run-script install` runs the install trio, and `run-script prepare`
//     the prepare one, when the main script exists;
//   - any other event runs alone. If it has hooks of its own (prepostinstall,
//     say), which npm ci never runs, --ignore-scripts keeps them out. Only
//     then: npm passes the flag on to the script's environment, so a nested
//     `npm run build` would skip prebuild (found in M24);
//   - npm's implicit node-gyp build runs as `npm exec --call`, which puts
//     npm's own node-gyp on PATH, as for any script.
//
// None of these run anything of a dependency: `npm run-script` and `npm
// exec` with no package run only the project's own scripts.
func rootCalls(scripts map[string]string, events []string) []rootCall {
	has := func(ev string) bool { return scripts[ev] != "" }
	var calls []rootCall
	done := map[string]bool{}
	for _, ev := range events {
		if done[ev] {
			continue
		}
		switch main := trios[ev]; {
		case ev == lockfile.ImplicitInstall:
			calls = append(calls, rootCall{args: []string{"exec", "--call", "node-gyp rebuild"}, events: []string{ev}})
		case main != "" && has(main):
			c := rootCall{args: []string{"run-script", main}}
			for _, e := range []string{"pre" + main, main, "post" + main} {
				if has(e) {
					c.events = append(c.events, e)
					done[e] = true
				}
			}
			calls = append(calls, c)
		default:
			c := rootCall{args: []string{"run-script", ev}, events: []string{ev}}
			if has("pre"+ev) || has("post"+ev) {
				c.args = append(c.args, "--ignore-scripts")
			}
			calls = append(calls, c)
		}
	}
	return calls
}

// rootScripts reads the project's own scripts from its package.json.
func rootScripts(fsys fs.FS) (map[string]string, error) {
	data, err := fs.ReadFile(fsys, "package.json")
	if err != nil {
		return nil, err
	}
	var m struct {
		Scripts map[string]string `json:"scripts"`
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("package.json: %w", err)
	}
	return m.Scripts, nil
}

// root is phase 5: it runs the project's own scripts, if it has any and the
// dependencies' phases passed (o is OK), and puts what happened in rep.
func (e Env) root(stdout, stderr io.Writer, inv lockfile.Inventory, o Outcome, rep *report.Report) Outcome {
	if len(inv.RootScripts) == 0 {
		return o
	}
	rs := &rep.RootScripts
	rs.Scripts = inv.RootScripts
	if o != OK {
		rs.State = report.RootNotRun
		return o
	}
	scripts, err := rootScripts(e.FS())
	if err != nil {
		rep.Error = fmt.Sprintf("reading your project's scripts: %v", err)
		fmt.Fprintf(stderr, "guardpm "+e.command()+": %s\n", rep.Error)
		return EnvError
	}
	fmt.Fprintf(stdout, "\nEvery dependency passed. Running your project's own scripts (%s) on the host, OUTSIDE guardpm's sandbox, as npm ci would (spec D3): they run with your full access.\n",
		strings.Join(inv.RootScripts, ", "))
	var ran []string
	for _, c := range rootCalls(scripts, inv.RootScripts) {
		fmt.Fprintf(stdout, "guardpm "+e.command()+": running `npm %s` (outside the sandbox)\n", strings.Join(c.args, " "))
		code, err := e.Npm(e.interrupt(), c.args, e.Environ, stdout, stderr)
		if intr := e.interrupt(); intr.Err() != nil {
			rs.State, rs.Failed, rs.NotRun = report.RootFailed, c.events, notRun(inv.RootScripts, ran, c.events)
			rep.Stopped = &report.Stop{
				Reason: context.Cause(intr).Error() + ".",
				Advice: "Your project's own " + strings.Join(c.events, "/") + " was stopped, with everything npm had started for it; the dependencies' pins stand. Run `guardpm " + e.command() + "` again.",
			}
			return Interrupted
		}
		if err != nil || code != 0 {
			if err != nil {
				fmt.Fprintf(stderr, "guardpm "+e.command()+": running `npm %s`: %v\n", strings.Join(c.args, " "), err)
			}
			rs.State, rs.Failed, rs.NotRun = report.RootFailed, c.events, notRun(inv.RootScripts, ran, c.events)
			return Incomplete
		}
		ran = append(ran, c.events...)
	}
	rs.State = report.RootRan
	return OK
}

// notRun are the events after the failed call's.
func notRun(all, ran, failed []string) []string {
	var out []string
	for _, ev := range all {
		if !slices.Contains(ran, ev) && !slices.Contains(failed, ev) {
			out = append(out, ev)
		}
	}
	return out
}
