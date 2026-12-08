package run

import (
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/yashraghav25/guardpm/internal/decide"
	"github.com/yashraghav25/guardpm/internal/decoy"
	"github.com/yashraghav25/guardpm/internal/doctor"
	"github.com/yashraghav25/guardpm/internal/lockfile"
	"github.com/yashraghav25/guardpm/internal/policy"
	"github.com/yashraghav25/guardpm/internal/proxy"
	"github.com/yashraghav25/guardpm/internal/runlog"
	"github.com/yashraghav25/guardpm/internal/runplan"
	"github.com/yashraghav25/guardpm/internal/sandbox"
)

// ---- a fake project + machine ------------------------------------------------------

type npmCall struct {
	args, env []string
}

type fakeEnv struct {
	before, after fstest.MapFS // the project before and after `npm ci`
	fetched       bool
	symlinkNM     bool
	report        doctor.Report
	npmExit       int
	npmErr        error
	calls         []npmCall // host npm calls: the fetch, then root scripts
	environ       []string
	tempDir       string
	// duringNpm runs in every npm call, before the fake does its part; it
	// can stand in for npm being killed (M27), returning stopped.
	duringNpm func(stop context.Context, args []string) (code int, stopped bool)
	// rootExit fails the root-script npm call (M24) with this args[1]
	// ("install", "prepare", "--call" for node-gyp, …).
	rootExit map[string]int

	outerResult sandbox.Result
	outerErr    error
	outers      []sandbox.Outer   // outer sandboxes started
	runDirSeen  map[string][]byte // run folder contents while the sandbox ran
	// shimLog edits what the simulated shim records in the run log; the
	// default records every script the inventory expects, as a working
	// shim would (M14).
	shimLog func([]runlog.Entry) []runlog.Entry

	frozen    bool             // --frozen-policy
	install   []string         // guardpm install's specs (M26)
	interrupt context.Context  // Env.Interrupt (M27)
	jsonFile  string           // --json (M25)
	written   []*policy.Policy // policies saved
	removed   []string         // packages removed (D17)

	net fakeNet // the proxy (M19)

	// The decoy watcher (M22). realWatch uses the real inotify one, and
	// then the run folder isn't snapshot (that would read every decoy).
	watch     fakeWatch
	watchErr  error // Watch itself fails
	realWatch bool
	// during is what "the scripts" do while the outer sandbox runs.
	during  func(o sandbox.Outer)
	stopped bool // the kill switch ended the outer sandbox
}

// fakeWatch stands in for the decoy watcher: Stop reports the touches a
// test plants; fire plants one while the sandbox runs and raises the alarm,
// as the real watcher does for a hard block.
type fakeWatch struct {
	homes   map[string]decoy.Home
	alarm   func()
	touches []decoy.Touch
	err     error
	stops   int
}

func (w *fakeWatch) Stop() ([]decoy.Touch, error) { w.stops++; return w.touches, w.err }

func (w *fakeWatch) fire(t decoy.Touch) {
	w.touches = append(w.touches, t)
	w.alarm()
}

// fakeNet stands in for the proxy: it records every socket asked for, and
// reports the events a test plants (as if scripts had tried to connect).
type fakeNet struct {
	listens map[string]netListen // by id
	events  []proxy.Event
	closed  bool
	// The canaries it was told to scan for (M23), and the alarm.
	canaries []string
	alarm    func()
	scanLate bool // Scan was called after a Listen
	scanErr  error
}

func (n *fakeNet) Scan(canaries []string, alarm func()) error {
	n.scanLate = n.scanLate || len(n.listens) > 0
	n.canaries, n.alarm = canaries, alarm
	return n.scanErr
}

// leak plants a request from the package at path carrying a canary, as the
// proxy logs it, and raises the alarm if fire.
func (f *fakeEnv) leak(path, host, where string, fire bool) {
	f.net.events = append(f.net.events, proxy.Event{Socket: path, Host: host, Port: 80, Method: "POST", Allowed: true, Canary: where})
	if fire {
		f.net.alarm()
	}
}

type netListen struct {
	path  string
	allow []string
}

func (n *fakeNet) Listen(id, path string, allow []string) error {
	if n.listens == nil {
		n.listens = map[string]netListen{}
	}
	if _, dup := n.listens[id]; dup {
		return errors.New("duplicate socket id " + id)
	}
	n.listens[id] = netListen{path: path, allow: slices.Clone(allow)}
	return nil
}
func (n *fakeNet) Events() []proxy.Event { return n.events }
func (n *fakeNet) Close() error          { n.closed = true; return nil }

// denied plants a refused connection from the package at path.
func (f *fakeEnv) denied(path, host string) {
	f.net.events = append(f.net.events, proxy.Event{Socket: path, Host: host, Port: 443, Method: "CONNECT"})
}

// perfectShim is the run log of a run where npm handed every install script
// to the shim: one "ran" entry per event, and the denied ones skipped.
func perfectShim(project fs.FS) ([]runlog.Entry, error) {
	inv, err := lockfile.Load(project)
	if err != nil {
		return nil, err
	}
	var out []runlog.Entry
	for _, p := range inv.Scripted() {
		for _, ev := range p.Events {
			ev, _, _ = strings.Cut(ev, " ")
			action := runlog.Ran
			if p.DeniedByNPM {
				action = runlog.DeniedByNPM
			}
			out = append(out, runlog.Entry{Path: p.Path, Name: p.Name, Version: p.Version, Event: ev, Action: action})
		}
	}
	for _, ev := range inv.RootScripts {
		out = append(out, runlog.Entry{Path: "", Event: ev, Action: runlog.DeferredRoot})
	}
	return out, nil
}

func newFake() *fakeEnv {
	return &fakeEnv{
		before:  fstest.MapFS{},
		after:   fstest.MapFS{},
		report:  doctor.Report{Results: []doctor.Result{{Name: "Platform", Status: doctor.OK}}},
		environ: []string{"PATH=/usr/bin", "HOME=/home/dev"},
	}
}

// lock writes package.json + package-lock.json into both views, and the
// installed package.json files (with binding.gyp where asked) into "after".
func (f *fakeEnv) lock(root map[string]any, pkgs map[string]map[string]any, installed map[string]map[string]any) {
	rootJSON, _ := json.Marshal(root)
	all := map[string]any{"": map[string]any{}}
	for k, v := range pkgs {
		all[k] = v
	}
	lockJSON, _ := json.Marshal(map[string]any{"lockfileVersion": 3, "packages": all})
	for _, m := range []fstest.MapFS{f.before, f.after} {
		m["package.json"] = &fstest.MapFile{Data: rootJSON}
		m["package-lock.json"] = &fstest.MapFile{Data: lockJSON}
	}
	f.after["node_modules/.package-lock.json"] = &fstest.MapFile{Data: []byte("{}")}
	for path, manifest := range installed {
		gyp, _ := manifest["binding.gyp"].(bool)
		delete(manifest, "binding.gyp")
		data, _ := json.Marshal(manifest)
		f.after[path+"/package.json"] = &fstest.MapFile{Data: data}
		if gyp {
			f.after[path+"/binding.gyp"] = &fstest.MapFile{Data: []byte("{}")}
		}
	}
}

type symlinkInfo struct{ fs.FileInfo }

func (symlinkInfo) Mode() fs.FileMode  { return fs.ModeSymlink | 0o777 }
func (symlinkInfo) Name() string       { return "node_modules" }
func (symlinkInfo) Size() int64        { return 0 }
func (symlinkInfo) ModTime() time.Time { return time.Time{} }
func (symlinkInfo) IsDir() bool        { return false }
func (symlinkInfo) Sys() any           { return nil }

func (f *fakeEnv) env() Env {
	return Env{
		FS: func() fs.FS {
			if f.fetched {
				return f.after
			}
			return f.before
		},
		Lstat: func(name string) (fs.FileInfo, error) {
			if name == "node_modules" && f.symlinkNM {
				return symlinkInfo{}, nil
			}
			return nil, fs.ErrNotExist
		},
		Doctor: func() doctor.Report { return f.report },
		Npm: func(stop context.Context, args, env []string, stdout, stderr io.Writer) (int, error) {
			f.calls = append(f.calls, npmCall{args: args, env: env})
			if f.duringNpm != nil {
				if code, stopped := f.duringNpm(stop, args); stopped {
					return code, nil
				}
			}
			if args[0] == "run-script" || args[0] == "exec" { // the project's own scripts (M24)
				io.WriteString(stdout, "ran "+strings.Join(args, " ")+"\n")
				return f.rootExit[args[1]], nil
			}
			if f.npmErr == nil && f.npmExit == 0 {
				f.fetched = true
				io.WriteString(stdout, "added N packages\n")
			}
			return f.npmExit, f.npmErr
		},
		Environ:      f.environ,
		ProjectDir:   "/home/dev/app",
		Self:         "/usr/local/bin/guardpm",
		NodeDir:      "/usr/local/bin",
		NodeHeaders:  true,
		Hardening:    true,
		TempDir:      f.tempDir,
		FrozenPolicy: f.frozen,
		JSONFile:     f.jsonFile,
		Install:      f.install,
		Interrupt:    f.interrupt,
		Version:      "test",
		WritePolicy: func(p *policy.Policy) error {
			f.written = append(f.written, p.Clone())
			return nil
		},
		RemovePackage: func(installPath string) error {
			f.removed = append(f.removed, installPath)
			return nil
		},
		Network: func() Network { return &f.net },
		Watch: func(homes map[string]decoy.Home, alarm func()) (Watcher, error) {
			if f.realWatch {
				w, err := decoy.Watch(homes, alarm)
				if err != nil {
					return nil, err
				}
				return w, nil
			}
			if f.watchErr != nil {
				return nil, f.watchErr
			}
			f.watch.homes, f.watch.alarm = homes, alarm
			return &f.watch, nil
		},
		Outer: func(stop context.Context, o sandbox.Outer, stdout, stderr io.Writer) (sandbox.Result, error) {
			f.outers = append(f.outers, o)
			f.runDirSeen = map[string][]byte{}
			if !f.realWatch {
				filepath.WalkDir(o.RunDir, func(p string, d fs.DirEntry, err error) error {
					if err == nil {
						rel, _ := filepath.Rel(o.RunDir, p)
						data, _ := os.ReadFile(p)
						f.runDirSeen[rel] = data
					}
					return nil
				})
			}
			if _, err := o.Args(); err != nil {
				return sandbox.Result{}, err
			}
			// The shim's side of the run log, through the plan, as the
			// real shim finds it.
			plan, err := runplan.Read(o.PlanFile)
			if err != nil {
				return sandbox.Result{}, err
			}
			entries, err := perfectShim(f.after)
			if err != nil {
				return sandbox.Result{}, err
			}
			if f.shimLog != nil {
				entries = f.shimLog(entries)
			}
			for _, e := range entries {
				if err := runlog.Append(plan.RunLog, e); err != nil {
					return sandbox.Result{}, err
				}
			}
			if f.during != nil {
				f.during(o)
			}
			if stop.Err() != nil {
				// Killed, as sandbox.Run reports it.
				f.stopped = true
				return sandbox.Result{Stopped: true, ExitCode: -1}, nil
			}
			return f.outerResult, f.outerErr
		},
	}
}

func (f *fakeEnv) run(t *testing.T) (Outcome, string, string) {
	t.Helper()
	// A short folder: t.TempDir() carries the test's name, and sockets need
	// paths under 108 bytes (listenAll refuses longer ones).
	dir, err := os.MkdirTemp("", "gt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	f.tempDir = dir
	var out, errb strings.Builder
	o := CI(f.env(), &out, &errb)
	if entries, _ := os.ReadDir(f.tempDir); len(entries) != 0 {
		t.Errorf("the run folder wasn't removed: %v", entries)
	}
	if f.watch.alarm != nil && f.watch.stops != 1 {
		t.Errorf("the decoy watcher was stopped %d times, want once", f.watch.stops)
	}
	// The M8 review focus: no npm call may ever run package code.
	// Since M24 the one exception: the project's own scripts, by name, after
	// the fetch, with the user's environment, as npm ci runs them. Never a
	// dependency's.
	for i, c := range f.calls {
		if i == 0 || c.args[0] == "ci" || c.args[0] == "install" {
			assertNoScripts(t, c)
			continue
		}
		assertRootCall(t, c, f.environ)
	}
	// The M15 review focus: no policy guardpm writes on its own grants
	// anything the committed one didn't.
	if before, err := readPolicy(f.before); err == nil {
		for _, w := range f.written {
			if names := policy.Widens(before, w); len(names) > 0 {
				t.Errorf("the run widened the permissions of %v", names)
			}
		}
	}
	if f.frozen && len(f.written) > 0 {
		t.Error("--frozen-policy, but the policy was written")
	}
	return o, out.String(), errb.String()
}

// sri is a well-formed integrity for s (the policy accepts nothing else).
func sri(s string) string {
	sum := sha512.Sum512([]byte(s))
	return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
}

// pkgSpec is one scripted package in a scenario project.
type pkgSpec struct {
	name, version string
	optional      bool
	notInstalled  bool // in the lockfile, but npm ci didn't install it (another OS)
}

// project sets up a project whose packages each have one postinstall
// script, and the committed policy pol (nil: no policy file).
func (f *fakeEnv) project(pol *policy.Policy, pkgs ...pkgSpec) {
	lock := map[string]map[string]any{}
	installed := map[string]map[string]any{}
	for _, p := range pkgs {
		path := "node_modules/" + p.name
		lock[path] = map[string]any{"version": p.version, "integrity": sri(p.name + "@" + p.version), "hasInstallScript": true, "optional": p.optional}
		if !p.notInstalled {
			installed[path] = map[string]any{"name": p.name, "version": p.version, "scripts": map[string]string{"postinstall": "node install.js"}}
		}
	}
	f.lock(map[string]any{"name": "app"}, lock, installed)
	if pol != nil {
		data, err := policy.Marshal(pol)
		if err != nil {
			panic(err)
		}
		f.before[policy.FileName] = &fstest.MapFile{Data: data}
		f.after[policy.FileName] = &fstest.MapFile{Data: data}
	}
}

// approved is a policy approving name@version with perms.
func approved(name, version string, perms policy.Permissions) *policy.Policy {
	p := policy.New()
	p.AddPin(name, policy.Pin{Version: version, Integrity: sri(name + "@" + version)})
	p.Grant(name, perms)
	return p
}

// failing makes the simulated shim record these packages' scripts as failed
// (exit 1), or as optional failures, and drops the entries of packages npm
// never got to.
func failing(failed, optionalFailed, notReached []string) func([]runlog.Entry) []runlog.Entry {
	return func(es []runlog.Entry) []runlog.Entry {
		var out []runlog.Entry
		for _, e := range es {
			switch {
			case slices.Contains(notReached, e.Name):
				continue
			case slices.Contains(failed, e.Name):
				e.ExitCode = 1
			case slices.Contains(optionalFailed, e.Name):
				e.Action, e.ExitCode = runlog.OptionalFailed, 1
			}
			out = append(out, e)
		}
		return out
	}
}

// assertRootCall: an npm call that runs only the project's own scripts.
func assertRootCall(t *testing.T, c npmCall, environ []string) {
	t.Helper()
	rootEvents := []string{"preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare"}
	ok := len(c.args) >= 2 && len(c.args) <= 3 && c.args[0] == "run-script" && slices.Contains(rootEvents, c.args[1]) &&
		(len(c.args) == 2 || c.args[2] == "--ignore-scripts")
	ok = ok || slices.Equal(c.args, []string{"exec", "--call", "node-gyp rebuild"})
	if !ok {
		t.Errorf("host npm %v: neither the fetch nor one of the project's own scripts", c.args)
	}
	if !slices.Equal(c.env, environ) {
		t.Errorf("npm %v ran with env %v, want the user's own, as npm ci would", c.args, c.env)
	}
}

func assertNoScripts(t *testing.T, c npmCall) {
	t.Helper()
	// The M26 review focus: npm reads options only before "--", and there
	// the only one is --ignore-scripts; after it, only package specs.
	opts := c.args
	if i := slices.Index(c.args, "--"); i >= 0 {
		opts = c.args[:i]
	}
	if !slices.Contains(opts, "--ignore-scripts") {
		t.Errorf("npm %v: missing --ignore-scripts, where npm reads it as an option", c.args)
	}
	for _, a := range opts {
		if a != "ci" && a != "install" && a != "--ignore-scripts" {
			t.Errorf("npm %v: %q reaches npm as an option", c.args, a)
		}
	}
	forced := false
	for _, kv := range c.env {
		name, val, _ := strings.Cut(kv, "=")
		if strings.EqualFold(name, "npm_config_ignore_scripts") || strings.EqualFold(name, "npm_config_ignore-scripts") {
			if name != "npm_config_ignore_scripts" || val != "true" {
				t.Errorf("npm env has %q; only npm_config_ignore_scripts=true may be present", kv)
			}
			forced = true
		}
	}
	if !forced {
		t.Error("npm env doesn't force npm_config_ignore_scripts=true")
	}
}

// ---- tests ---------------------------------------------------------------------------

// scripted is a project whose install scripts must run: esbuild (lockfile
// flag) and addon (binding.gyp only, invisible before fetching).
func scripted(f *fakeEnv, rootScripts map[string]string) {
	f.lock(
		map[string]any{"name": "app", "scripts": rootScripts},
		map[string]map[string]any{
			"node_modules/plain":   {"version": "1.0.0"},
			"node_modules/esbuild": {"version": "0.25.0", "integrity": "sha512-esbuild", "hasInstallScript": true},
			"node_modules/addon":   {"version": "1.0.0"},
		},
		map[string]map[string]any{
			"node_modules/plain":   {"name": "plain", "version": "1.0.0"},
			"node_modules/esbuild": {"name": "esbuild", "version": "0.25.0", "scripts": map[string]string{"postinstall": "node install.js"}},
			"node_modules/addon":   {"name": "addon", "version": "1.0.0", "binding.gyp": true},
		},
	)
}

func TestFetchThenRebuildInTheOuterSandbox(t *testing.T) {
	f := newFake()
	scripted(f, nil)
	o, out, errOut := f.run(t)
	if o != OK {
		t.Fatalf("outcome %v, want OK; stderr: %s", o, errOut)
	}
	if len(f.calls) != 1 || !slices.Equal(f.calls[0].args, []string{"ci", "--ignore-scripts"}) {
		t.Errorf("host npm calls = %+v, want exactly `npm ci --ignore-scripts`", f.calls)
	}
	if len(f.outers) != 1 {
		t.Fatalf("outer sandbox started %d times, want once", len(f.outers))
	}
	ob := f.outers[0]

	// The one npm that runs scripts: inside the sandbox, through the shim,
	// with npm's own allowScripts gate out of the way (spec D16).
	if !slices.Equal(ob.Command, []string{"npm", "rebuild", "--script-shell=" + sandbox.ShimPath, "--dangerously-allow-all-scripts"}) {
		t.Errorf("command = %v", ob.Command)
	}
	if slices.Contains(ob.Command, "--ignore-scripts") {
		t.Error("the rebuild must run scripts")
	}
	if ob.ProjectDir != "/home/dev/app" || ob.Self != "/usr/local/bin/guardpm" || ob.NodeDir != "/usr/local/bin" {
		t.Errorf("outer = %+v", ob)
	}
	// npm inside uses guardpm's config and cache, not the user's, and local
	// headers for native addons (spec D6).
	want := map[string]string{
		"npm_config_userconfig": filepath.Join(ob.RunDir, "npmrc"),
		"npm_config_cache":      filepath.Join(ob.RunDir, "npm-cache"),
		"npm_config_nodedir":    "/usr/local",
	}
	for k, v := range want {
		if ob.Env[k] != v {
			t.Errorf("env %s = %q, want %q", k, ob.Env[k], v)
		}
	}
	// The run folder existed with its files while npm ran, and is gone now.
	for _, name := range []string{"npmrc", "passwd", "group", "home", "npm-cache"} {
		if _, ok := f.runDirSeen[name]; !ok {
			t.Errorf("run folder lacked %s while the sandbox ran", name)
		}
	}
	if !strings.HasPrefix(string(f.runDirSeen["passwd"]), "guardpm:x:") || strings.Count(string(f.runDirSeen["passwd"]), "\n") != 1 {
		t.Errorf("passwd = %q, want a single guardpm entry", f.runDirSeen["passwd"])
	}
	if strings.Contains(string(f.runDirSeen["npmrc"]), "authToken") {
		t.Error("npm config in the sandbox must carry no credentials")
	}

	for _, s := range []string{
		"fetched 3 packages; no package code ran.",
		"running the install scripts of 2 packages with `npm rebuild --script-shell=" + sandbox.ShimPath + " --dangerously-allow-all-scripts`",
		"inside guardpm's outer sandbox (a decoy home, no secrets, network only through guardpm's proxy), each package in its own inner sandbox",
		"Completeness check: passed. 2 install scripts of 2 packages went through guardpm's shim.",
		"Result: OK. Every dependency's install scripts passed in their sandboxes.",
		"Done.",
	} {
		mustContain(t, out, s)
	}

	// The run plan the shim works from (M13): written into the run folder
	// before the sandbox started, and mounted read-only (sandbox tests).
	if ob.PlanFile != filepath.Join(ob.RunDir, runplan.FileName) {
		t.Errorf("plan file = %q", ob.PlanFile)
	}
	// The run log (M14): there, empty, before the sandbox started.
	if data, ok := f.runDirSeen[runlog.FileName]; !ok || len(data) != 0 {
		t.Errorf("the run log wasn't prepared empty: %q (present: %v)", data, ok)
	}
	plan := seenPlan(t, f)
	if plan.RunLog != filepath.Join(ob.RunDir, runlog.FileName) {
		t.Errorf("plan.RunLog = %q", plan.RunLog)
	}
	if plan.ProjectDir != "/home/dev/app" || plan.NodeDir != "/usr/local/bin" || !plan.Hardening || plan.ScriptTimeoutSeconds != 600 {
		t.Errorf("plan = %+v", plan)
	}
	sock := func(n string) string { return filepath.Join(ob.RunDir, "net", n+".sock") }
	wantPkgs := []runplan.Package{
		{Path: "node_modules/addon", Name: "addon", Version: "1.0.0", Status: "new", Permissions: runplan.Permissions{}, Socket: sock("0")},
		{Path: "node_modules/esbuild", Name: "esbuild", Version: "0.25.0", Integrity: "sha512-esbuild", Status: "new", Permissions: runplan.Permissions{}, Socket: sock("1")},
	}
	// Decoy homes and tokens (M21): one of each per package, checked here
	// and in TestDecoysPerSandbox, then left out of the comparison.
	for i := range plan.Packages {
		p := &plan.Packages[i]
		if p.Home != filepath.Join(ob.RunDir, "homes", strconv.Itoa(i)) || len(p.DecoyEnv) != 5 {
			t.Errorf("%s: home %q, %d decoy tokens", p.Path, p.Home, len(p.DecoyEnv))
		}
		p.Home, p.DecoyEnv = "", nil
	}
	if !reflect.DeepEqual(plan.Packages, wantPkgs) {
		t.Errorf("plan packages:\n got %+v\nwant %+v", plan.Packages, wantPkgs)
	}
	// The network (M19): one socket per package, each with its own hosts
	// (none here), one for the outer sandbox, and all of them closed once the
	// sandbox is gone.
	if ob.ProxySocket != sock("outer") {
		t.Errorf("outer socket %q", ob.ProxySocket)
	}
	wantNet := map[string]netListen{
		"outer":                {path: sock("outer")},
		"node_modules/addon":   {path: sock("0")},
		"node_modules/esbuild": {path: sock("1")},
	}
	if !reflect.DeepEqual(f.net.listens, wantNet) {
		t.Errorf("sockets:\n got %+v\nwant %+v", f.net.listens, wantNet)
	}
	if !f.net.closed {
		t.Error("the proxy wasn't closed")
	}
}

// Each package's socket allows exactly its own hosts; the outer one, all of
// them; a package that doesn't run gets none (M19 review focus).
func TestEachSocketGetsItsOwnHosts(t *testing.T) {
	f := newFake()
	pol := approved("a", "1.0.0", policy.Permissions{Network: []string{"a.example"}})
	pol.AddPin("b", policy.Pin{Version: "1.0.0", Integrity: sri("b@1.0.0")})
	pol.Grant("b", policy.Permissions{Network: []string{"b.example", "shared.example"}})
	f.project(pol, pkgSpec{name: "a", version: "1.0.0"}, pkgSpec{name: "b", version: "1.0.0"}, pkgSpec{name: "c", version: "1.0.0"})
	if o, _, errOut := f.run(t); o != OK {
		t.Fatalf("outcome %v\n%s", o, errOut)
	}
	got := map[string][]string{}
	for id, l := range f.net.listens {
		got[id] = l.allow
	}
	want := map[string][]string{
		"outer":          {"a.example", "b.example", "shared.example"},
		"node_modules/a": {"a.example"},
		"node_modules/b": {"b.example", "shared.example"},
		"node_modules/c": nil,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("allowlists:\n got %v\nwant %v", got, want)
	}
	paths := map[string]bool{}
	for _, l := range f.net.listens {
		if paths[l.path] {
			t.Errorf("two sockets share %s", l.path)
		}
		paths[l.path] = true
	}
	plan := seenPlan(t, f)
	for _, p := range plan.Packages {
		if p.Socket != f.net.listens[p.Path].path {
			t.Errorf("%s: plan socket %q, listener %q", p.Path, p.Socket, f.net.listens[p.Path].path)
		}
	}
}

// A refused connection is a violation even when the script exits 0
// (spec D5, D8; benchmark A9): the package fails, and nothing is pinned.
func TestDeniedConnectionsFailThePackage(t *testing.T) {
	tests := []struct {
		name   string
		policy *policy.Policy
		pkg    pkgSpec
		want   string
	}{
		{"new", nil, pkgSpec{name: "a", version: "1.0.0"},
			"a@1.0.0 (new): its install scripts failed with no permissions. It tried to contact evil.example. If you trust it and it needs that, approve it: guardpm approve a --net evil.example"},
		{"changed, quietly trying a new host (A9)", approved("a", "1.0.0", policy.Permissions{Network: []string{"ok.example"}}), pkgSpec{name: "a", version: "1.0.1"},
			"a@1.0.1 (changed from 1.0.0): it failed with the permissions approved for 1.0.0 (network: ok.example). It tried to contact evil.example. This version wants more than the one you approved."},
		{"approved", approved("a", "1.0.0", policy.Permissions{}), pkgSpec{name: "a", version: "1.0.0"},
			"a@1.0.0 (approved): its install scripts failed with the permissions you approved (none). It tried to contact evil.example."},
		{"optional: never softened", nil, pkgSpec{name: "a", version: "1.0.0", optional: true},
			"a@1.0.0 new, optional none FAILED → needs approval 0.0s"}, // not "(optional: removed)"
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFake()
			f.project(tt.policy, tt.pkg)
			f.denied("node_modules/a", "evil.example") // the script exits 0 (perfectShim)
			o, out, _ := f.run(t)
			if o != Incomplete || strings.Contains(out, "Done.") {
				t.Errorf("outcome %v, output:\n%s", o, out)
			}
			mustContain(t, out, tt.want)
			if strings.Contains(out, "it was removed") || len(f.removed) != 0 {
				t.Error("a package that tried a refused host was treated as an optional failure")
			}
			for _, w := range f.written {
				if e := w.Packages["a"]; e != nil && slices.ContainsFunc(e.Pins, func(p policy.Pin) bool { return p.Version == tt.pkg.version && tt.policy == nil }) {
					t.Error("a package that tried a refused host was pinned")
				}
			}
		})
	}
}

// npm itself being refused only warns: the packages decide the outcome.
func TestOuterDenialsWarn(t *testing.T) {
	f := newFake()
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"})
	f.denied("outer", "registry.example")
	o, out, _ := f.run(t)
	if o != OK {
		t.Errorf("outcome %v", o)
	}
	mustContain(t, out, "Warnings: - npm itself (in the outer sandbox) tried to contact registry.example, which no package is allowed.")
}

func TestTestHosts(t *testing.T) {
	got := testHosts("downloads.guardpm.test=127.0.0.1, Other.GUARDPM.test=::1,github.com=127.0.0.1,x.guardpm.test=10.0.0.1,bad,y.guardpm.test=")
	if len(got) != 2 || got["downloads.guardpm.test"].String() != "127.0.0.1" || got["other.guardpm.test"].String() != "::1" {
		t.Errorf("testHosts = %v; only *.guardpm.test names on loopback addresses count", got)
	}
	if len(testHosts("")) != 0 {
		t.Error("empty setting")
	}
}

func TestSocketPathsMustFit(t *testing.T) {
	// A real folder whose socket paths would be too long: it must be the
	// length that refuses them, not a missing folder.
	long := filepath.Join(os.TempDir(), "gt-"+strings.Repeat("x", 100))
	if err := os.MkdirAll(long, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(long) })
	n := &fakeNet{}
	_, _, err := listenAll(n, long, decide.Plan{})
	if err == nil || !strings.Contains(err.Error(), "too long for a Unix socket") {
		t.Errorf("err = %v, want the path refused as too long", err)
	}
	if len(n.listens) != 0 {
		t.Errorf("listened anyway: %v", n.listens)
	}
}

func seenPlan(t *testing.T, f *fakeEnv) *runplan.Plan {
	t.Helper()
	var plan runplan.Plan
	if err := json.Unmarshal(f.runDirSeen[runplan.FileName], &plan); err != nil {
		t.Fatalf("the run folder had no readable plan while the sandbox ran: %v", err)
	}
	return &plan
}

// The plan carries decide's verdict: approved packages with their grants,
// npm-denied ones marked so the shim skips them, unknown ones new (D5, D16).
func TestPlanCarriesThePolicysVerdicts(t *testing.T) {
	// The policy accepts only well-formed hashes.
	integrity := func(s string) string {
		sum := sha512.Sum512([]byte(s))
		return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	}
	f := newFake()
	f.lock(map[string]any{"name": "app", "allowScripts": map[string]any{"core-js": false}},
		map[string]map[string]any{
			"node_modules/esbuild": {"version": "0.25.0", "integrity": integrity("esbuild"), "hasInstallScript": true},
			"node_modules/core-js": {"version": "3.0.0", "integrity": integrity("core-js"), "hasInstallScript": true},
			"node_modules/sharp":   {"version": "0.33.0", "integrity": integrity("sharp, re-published"), "hasInstallScript": true, "optional": true},
		},
		map[string]map[string]any{
			"node_modules/esbuild": {"name": "esbuild", "version": "0.25.0", "scripts": map[string]string{"postinstall": "node install.js"}},
			"node_modules/core-js": {"name": "core-js", "version": "3.0.0", "scripts": map[string]string{"postinstall": "node postinstall"}},
			"node_modules/sharp":   {"name": "sharp", "version": "0.33.0", "scripts": map[string]string{"install": "node install"}},
		})
	pol := policy.New()
	pol.Packages["esbuild"] = &policy.Entry{
		Pins:        []policy.Pin{{Version: "0.25.0", Integrity: integrity("esbuild")}},
		Permissions: policy.Permissions{Network: []string{"registry.npmjs.org"}},
	}
	pol.Packages["sharp"] = &policy.Entry{
		Pins:        []policy.Pin{{Version: "0.33.0", Integrity: integrity("sharp")}},
		Permissions: policy.Permissions{BuildTools: true},
	}
	data, err := policy.Marshal(pol)
	if err != nil {
		t.Fatal(err)
	}
	f.before[policy.FileName] = &fstest.MapFile{Data: data}
	f.after[policy.FileName] = &fstest.MapFile{Data: data}

	if o, _, errOut := f.run(t); o != OK {
		t.Fatalf("outcome %v; stderr: %s", o, errOut)
	}
	got := map[string]runplan.Package{}
	for _, p := range seenPlan(t, f).Packages {
		got[p.Name] = p
	}
	if p := got["esbuild"]; p.Status != "approved" || !slices.Equal(p.Permissions.Network, []string{"registry.npmjs.org"}) {
		t.Errorf("esbuild = %+v, want approved with its network grant", p)
	}
	if p := got["core-js"]; p.Status != "denied-by-npm-policy" || !p.DeniedByNPM {
		t.Errorf("core-js = %+v, want denied by npm", p)
	}
	// A changed package runs under its previous version's grants, never more
	// (spec D5).
	if p := got["sharp"]; p.Status != "changed" || !p.Permissions.BuildTools || !p.Optional {
		t.Errorf("sharp = %+v, want changed and optional, with the old version's buildTools", p)
	}
}

// The shim defers the project's own scripts (M12), and phase 5 runs them
// once the dependencies have passed (M24; more in root_test.go).
func TestProjectScriptsAreDeferredThenRun(t *testing.T) {
	f := newFake()
	scripted(f, map[string]string{"postinstall": "husky"})
	o, out, errOut := f.run(t)
	if o != OK {
		t.Fatalf("outcome %v\n%s\n%s", o, out, errOut)
	}
	mustContain(t, out, "(1 of your project's own held back until the end)") // the deferral the shim recorded
	if len(f.calls) != 2 || !slices.Equal(f.calls[1].args, []string{"run-script", "postinstall"}) {
		t.Errorf("host npm calls %+v, want the fetch, then the project's postinstall", f.calls)
	}
}

// M14: npm succeeded, but the run log doesn't show every install script
// going through the shim. That's a failed install, never "Done.".
func TestRoutingMismatchFailsTheInstall(t *testing.T) {
	tests := []struct {
		name   string
		edit   func([]runlog.Entry) []runlog.Entry
		stderr string
	}{
		{"nothing reached the shim", func([]runlog.Entry) []runlog.Entry { return nil },
			"esbuild@0.25.0 (node_modules/esbuild): its postinstall script never reached guardpm's shim"},
		{"npm's implicit node-gyp step bypassed it", func(es []runlog.Entry) []runlog.Entry {
			return slices.DeleteFunc(es, func(e runlog.Entry) bool { return e.Path == "node_modules/addon" })
		}, "addon@1.0.0 (node_modules/addon): its install script never reached guardpm's shim"},
		{"an entry for a package without scripts", func(es []runlog.Entry) []runlog.Entry {
			return append(es, runlog.Entry{Path: "node_modules/plain", Event: "install", Action: runlog.Ran})
		}, "node_modules/plain, which isn't a package with install scripts"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFake()
			scripted(f, nil)
			f.shimLog = tt.edit
			o, out, _ := f.run(t)
			if o != Incomplete {
				t.Errorf("outcome %v, want Incomplete", o)
			}
			for _, s := range []string{"Stopped: script routing mismatch", tt.stderr, "the install counts as failed"} {
				mustContain(t, out, s)
			}
			if strings.Contains(out, "Done.") || strings.Contains(out, "completeness check passed") {
				t.Errorf("a mismatch was reported as a success:\n%s", out)
			}
		})
	}
}

// A run log that can't be read vouches for nothing.
func TestUnreadableRunLogFailsTheInstall(t *testing.T) {
	f := newFake()
	scripted(f, nil)
	f.shimLog = func(es []runlog.Entry) []runlog.Entry {
		return append(es, runlog.Entry{Path: "node_modules/esbuild", Event: "postinstall", Action: "approved-by-me"})
	}
	o, out, _ := f.run(t)
	if o != Incomplete || strings.Contains(out, "Done.") {
		t.Errorf("outcome %v\nstdout: %s", o, out)
	}
	mustContain(t, out, "Stopped: script routing mismatch", "- the run log can't be read")
}

func TestRebuildFailures(t *testing.T) {
	tests := []struct {
		name    string
		result  sandbox.Result
		err     error
		want    Outcome
		message string
	}{
		{"a script failed", sandbox.Result{ExitCode: 1}, nil, Incomplete, "`npm rebuild` exited with 1"},
		{"timed out", sandbox.Result{ExitCode: -1, TimedOut: true, Duration: 2 * time.Hour}, nil, Incomplete, "Stopped: the install scripts were still running after 2h0m0s"},
		{"sandbox couldn't start", sandbox.Result{}, errors.New("bwrap missing"), EnvError, "couldn't start the outer sandbox: bwrap missing"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFake()
			scripted(f, nil)
			f.outerResult, f.outerErr = tt.result, tt.err
			o, out, errOut := f.run(t)
			if o != tt.want {
				t.Errorf("outcome %v", o)
			}
			mustContain(t, out+errOut, tt.message)
		})
	}
}

func TestNothingToRunIsOK(t *testing.T) {
	f := newFake()
	f.lock(map[string]any{"name": "app"},
		map[string]map[string]any{"node_modules/plain": {"version": "1.0.0"}},
		map[string]map[string]any{"node_modules/plain": {"name": "plain", "version": "1.0.0"}})
	o, out, _ := f.run(t)
	if o != OK {
		t.Errorf("outcome %v", o)
	}
	mustContain(t, out, "Result: OK. No dependency has install scripts to run.", "Done.")
	if len(f.outers) != 0 {
		t.Error("the outer sandbox started with nothing to run")
	}
}

func TestOnlyDeniedScriptsIsOK(t *testing.T) {
	f := newFake()
	f.lock(map[string]any{"name": "app", "allowScripts": map[string]any{"esbuild": false}},
		map[string]map[string]any{"node_modules/esbuild": {"version": "0.25.0", "hasInstallScript": true}},
		map[string]map[string]any{"node_modules/esbuild": {"name": "esbuild", "version": "0.25.0", "scripts": map[string]string{"postinstall": "x"}}})
	o, out, _ := f.run(t)
	if o != OK {
		t.Errorf("outcome %v; scripts the user denied aren't pending", o)
	}
	mustContain(t, out, "1 skipped (allowScripts)", "Skipped, because your package.json allowScripts denies them: esbuild@0.25.0.")
}

func TestRefusalsChangeNothing(t *testing.T) {
	tests := []struct {
		name   string
		setup  func(*fakeEnv)
		stderr string
	}{
		{"out-of-scope project", func(f *fakeEnv) {
			f.lock(map[string]any{"name": "app", "workspaces": []string{"a"}}, nil, nil)
		}, "workspaces"},
		{"no lockfile", func(f *fakeEnv) {
			f.before["package.json"] = &fstest.MapFile{Data: []byte(`{"name":"app"}`)}
		}, "no package-lock.json"},
		{"node_modules is a symlink", func(f *fakeEnv) {
			f.lock(map[string]any{"name": "app"}, nil, nil)
			f.symlinkNM = true
		}, "node_modules is a symlink"},
		{"machine can't sandbox", func(f *fakeEnv) {
			f.lock(map[string]any{"name": "app"}, nil, nil)
			f.report = doctor.Report{Results: []doctor.Result{{
				Name: "User namespaces", Status: doctor.Fail, Detail: "bwrap could not start",
				Cause: "AppArmor restriction", Fix: "sudo guardpm setup",
			}}}
		}, "sudo guardpm setup"},
		{"invalid policy", func(f *fakeEnv) {
			f.lock(map[string]any{"name": "app"}, nil, nil)
			f.before[policy.FileName] = &fstest.MapFile{Data: []byte(`{"packages": {"esbuild": {"pins": "nope"}}}`)}
		}, policy.FileName},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFake()
			tt.setup(f)
			o, out, errOut := f.run(t)
			if o != EnvError {
				t.Errorf("outcome %v, want EnvError", o)
			}
			if !strings.Contains(errOut, tt.stderr) {
				t.Errorf("stderr doesn't mention %q:\n%s", tt.stderr, errOut)
			}
			if len(f.calls) != 0 {
				t.Errorf("npm ran despite the refusal: %+v (stdout: %s)", f.calls, out)
			}
		})
	}
}

func TestDoctorWarningsDontBlock(t *testing.T) {
	f := newFake()
	f.lock(map[string]any{"name": "app"}, nil, nil)
	f.report = doctor.Report{Results: []doctor.Result{{Name: "Inner hardening", Status: doctor.Warn, Detail: "bubblewrap 0.6.1"}}}
	o, _, errOut := f.run(t)
	if o != OK || !strings.Contains(errOut, "warning") || !strings.Contains(errOut, "Inner hardening") {
		t.Errorf("outcome %v, stderr:\n%s", o, errOut)
	}
}

func TestNpmFailures(t *testing.T) {
	t.Run("npm exits non-zero", func(t *testing.T) {
		f := newFake()
		f.lock(map[string]any{"name": "app"}, nil, nil)
		f.npmExit = 1
		o, _, errOut := f.run(t)
		if o != EnvError || !strings.Contains(errOut, "failed with exit code 1") || !strings.Contains(errOut, "No package code ran") {
			t.Errorf("outcome %v, stderr:\n%s", o, errOut)
		}
	})
	t.Run("npm can't start", func(t *testing.T) {
		f := newFake()
		f.lock(map[string]any{"name": "app"}, nil, nil)
		f.npmErr = errNoNpm
		o, _, errOut := f.run(t)
		if o != EnvError || !strings.Contains(errOut, "npm not found") {
			t.Errorf("outcome %v, stderr:\n%s", o, errOut)
		}
	})
}

func TestNpmNoScriptsOverridesTheUsersEnvironment(t *testing.T) {
	environ := []string{
		"PATH=/usr/bin",
		"npm_config_ignore_scripts=false",
		"NPM_CONFIG_IGNORE_SCRIPTS=false",
		"npm_config_ignore-scripts=0",
		"npm_config_registry=https://registry.example/", // the user's config is kept
	}
	original := slices.Clone(environ)
	args, env := npmNoScripts(environ, "ci")
	assertNoScripts(t, npmCall{args: args, env: env})
	if !slices.Equal(environ, original) {
		t.Error("npmNoScripts modified its input")
	}
	if !slices.Contains(env, "npm_config_registry=https://registry.example/") || !slices.Contains(env, "PATH=/usr/bin") {
		t.Errorf("the rest of the user's environment must be kept: %v", env)
	}
	if !slices.Equal(args, []string{"ci", "--ignore-scripts"}) {
		t.Errorf("args = %v", args)
	}
}

// M20 review focus: the union of the granted variables, and nothing else of
// guardpm's environment, reaches the outer sandbox; an unset grant warns.
func TestGrantedVariablesReachTheOuterSandbox(t *testing.T) {
	f := newFake()
	f.environ = append(f.environ, "A_TOKEN=a-value", "B_SETTING=b-value", "UNGRANTED_SECRET=nope")
	pol := approved("a", "1.0.0", policy.Permissions{Env: []string{"A_TOKEN"}})
	pol.AddPin("b", policy.Pin{Version: "1.0.0", Integrity: sri("b@1.0.0")})
	pol.Grant("b", policy.Permissions{Env: []string{"B_SETTING", "B_MISSING"}})
	f.project(pol, pkgSpec{name: "a", version: "1.0.0"}, pkgSpec{name: "b", version: "1.0.0"})
	o, out, errOut := f.run(t)
	if o != OK {
		t.Fatalf("outcome %v\n%s", o, errOut)
	}
	env := f.outers[0].Env
	if env["A_TOKEN"] != "a-value" || env["B_SETTING"] != "b-value" {
		t.Errorf("outer env = %v, want both grants", env)
	}
	for _, k := range []string{"UNGRANTED_SECRET", "B_MISSING", "PATH", "HOME"} {
		if _, ok := env[k]; ok {
			t.Errorf("%s reached the outer sandbox", k)
		}
	}
	mustContain(t, out, "Warnings: - B_MISSING is granted to b, but it isn't set in guardpm's environment, so they ran without it.")
	// The plan tells each package's shim which names are its own.
	for _, p := range seenPlan(t, f).Packages {
		want := map[string][]string{"node_modules/a": {"A_TOKEN"}, "node_modules/b": {"B_MISSING", "B_SETTING"}}[p.Path]
		if !slices.Equal(p.Permissions.Env, want) {
			t.Errorf("%s: plan env %v, want %v", p.Path, p.Permissions.Env, want)
		}
	}
}

func TestGrantedEnv(t *testing.T) {
	env := map[string]string{"npm_config_cache": "/c"}
	missing := grantedEnv(env, []string{"X=1", "X=2", "Y=", "Z=3"}, []string{"X", "Y", "W"})
	if env["X"] != "2" || env["Y"] != "" || len(env) != 3 || !slices.Equal(missing, []string{"W"}) {
		t.Errorf("env %v, missing %v", env, missing)
	}
}

// M21: every sandbox gets its own decoys. The outer HOME has no ~/.npmrc
// (npm reads it at startup); each package's has one. No two sandboxes share
// a decoy value, and no real value from guardpm's environment is used.
func TestDecoysPerSandbox(t *testing.T) {
	f := newFake()
	// The real values sit in guardpm's environment as the run sees it, and
	// in this process's own (where a careless generator would look).
	f.environ = append(f.environ, "AWS_SECRET_ACCESS_KEY=REAL-SECRET-FROM-THE-DEVELOPER", "NPM_TOKEN=npm_REALREALREAL")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "REAL-SECRET-FROM-THE-DEVELOPER")
	t.Setenv("NPM_TOKEN", "npm_REALREALREAL")
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"}, pkgSpec{name: "b", version: "1.0.0"})
	if o, _, errOut := f.run(t); o != OK {
		t.Fatalf("outcome %v\n%s", o, errOut)
	}
	seen := f.runDirSeen
	for _, rel := range []string{"home/.aws/credentials", "home/.ssh/id_ed25519", "homes/0/.aws/credentials", "homes/0/.npmrc", "homes/1/.npmrc"} {
		if _, ok := seen[rel]; !ok {
			t.Errorf("%s wasn't planted", rel)
		}
	}
	if _, ok := seen["home/.npmrc"]; ok {
		t.Error("the outer home has a ~/.npmrc: npm would read it on every run")
	}
	outerEnv := f.outers[0].Env
	plan := seenPlan(t, f)
	values := map[string]string{}
	note := func(where, v string) {
		if isReal(v) {
			t.Errorf("%s holds a real value: %q", where, v)
		}
		if prev, dup := values[v]; dup {
			t.Errorf("%s and %s share the decoy %q", prev, where, v)
		}
		values[v] = where
	}
	for _, name := range decoy.EnvNames {
		note("outer "+name, outerEnv[name])
		for _, p := range plan.Packages {
			note(p.Path+" "+name, p.DecoyEnv[name])
		}
	}
	for rel, data := range seen {
		if isReal(string(data)) {
			t.Errorf("%s holds a real value", rel)
		}
	}
}

// isReal: s contains one of the real values TestDecoysPerSandbox puts in
// guardpm's environment (exact strings, so random decoys can't match).
func isReal(s string) bool {
	return strings.Contains(s, "REAL-SECRET-FROM-THE-DEVELOPER") || strings.Contains(s, "npm_REALREALREAL")
}
