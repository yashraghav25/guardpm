package run

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/internal/decoy"
	"github.com/yashraghav25/guardpm/internal/policy"
	"github.com/yashraghav25/guardpm/internal/report"
	"github.com/yashraghav25/guardpm/internal/runlog"
	"github.com/yashraghav25/guardpm/internal/runplan"
	"github.com/yashraghav25/guardpm/internal/sandbox"
)

// M25: the report (spec D12). `go test ./internal/run -run Golden -update`
// rewrites the golden files; review the diff like code.
var update = flag.Bool("update", false, "rewrite the golden report files")

// mixedRun is a run with a bit of everything: approved, changed and new
// packages that pass; a violation; an approved package that now fails and
// what it tried; an optional package that fails; warnings and notes; and
// the project's own script, which therefore doesn't run.
func mixedRun(t *testing.T) (*fakeEnv, Outcome, string, string) {
	t.Helper()
	pol := policy.New()
	approve := func(name, version string, perms policy.Permissions) {
		pol.AddPin(name, policy.Pin{Version: version, Integrity: sri(name + "@" + version)})
		pol.Grant(name, perms)
	}
	approve("esbuild", "0.25.0", policy.Permissions{Network: []string{"registry.npmjs.org"}})
	approve("sharp", "0.33.0", policy.Permissions{BuildTools: true})
	approve("needs-net", "2.0.0", policy.Permissions{})
	f := newFake()
	f.project(pol,
		pkgSpec{name: "esbuild", version: "0.25.0"},
		pkgSpec{name: "sharp", version: "0.34.0"},
		pkgSpec{name: "tiny", version: "1.0.0"},
		pkgSpec{name: "evil", version: "1.0.0"},
		pkgSpec{name: "needs-net", version: "2.0.0"},
		pkgSpec{name: "opt", version: "1.0.0", optional: true},
	)
	setRootScripts(f, map[string]string{"postinstall": "husky"})
	durations := map[string]int64{"esbuild": 1200, "sharp": 14000, "tiny": 300, "evil": 150, "needs-net": 420, "opt": 90}
	f.shimLog = func(es []runlog.Entry) []runlog.Entry {
		for i := range es {
			e := &es[i]
			e.DurationMs = durations[e.Name]
			switch e.Name {
			case "needs-net":
				e.ExitCode = 1
				e.TriedToExecute = []string{"/usr/bin/make", "/usr/bin/curl"}
				e.Allow = []string{"--build-tools", ""}
			case "opt":
				e.Action, e.ExitCode = runlog.OptionalFailed, 1
			}
		}
		return es
	}
	f.denied("node_modules/needs-net", "api.example.com")
	f.watch.touches = []decoy.Touch{
		{Owner: "node_modules/evil", Rel: ".aws/credentials", Tier: decoy.HardBlock},
		{Owner: "node_modules/tiny", Rel: ".npmrc", Tier: decoy.Warn},
		{Owner: "node_modules/tiny", Rel: ".ssh", Tier: decoy.Listed},
	}
	f.leak("node_modules/evil", "collect.example", "body", false)
	f.during = func(o sandbox.Outer) {
		plan, err := runplan.Read(o.PlanFile)
		if err != nil {
			t.Fatal(err)
		}
		// What the shim keeps of their output (M25); escapes included, as a
		// hostile script would print them.
		out := map[string]string{
			"node_modules/evil":      "> postinstall: node install.js\nlooking for keys\n\x1b[2Ksending 1 file\n",
			"node_modules/needs-net": "> postinstall: node install.js\ndownloading the prebuilt binary\nError: connect ECONNREFUSED\n  falling back to a build: make\nsh: 1: make: Permission denied\n",
		}
		for path, text := range out {
			if err := os.WriteFile(plan.OutputFile(path), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	f.jsonFile = filepath.Join(t.TempDir(), "report.json")
	o, out, errOut := f.run(t)
	return f, o, out, errOut
}

func TestGoldenReport(t *testing.T) {
	f, o, out, errOut := mixedRun(t)
	if o != Incomplete {
		t.Fatalf("outcome %v\n%s\n%s", o, out, errOut)
	}
	golden(t, "report-mixed.txt", []byte(out))
	data, err := os.ReadFile(f.jsonFile)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "report-mixed.json", data)

	// The JSON is the same report: versioned, and it says the same things.
	var rep report.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.SchemaVersion != report.SchemaVersion || rep.Result != report.Blocked || rep.ExitCode != 1 || len(rep.Packages) != 6 {
		t.Errorf("JSON: schema %d, result %s, exit %d, %d packages", rep.SchemaVersion, rep.Result, rep.ExitCode, len(rep.Packages))
	}
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	if string(got) != string(want) {
		t.Errorf("%s differs from the golden file (run with -update, and review the diff):\n--- got:\n%s", name, got)
	}
}

// The report never passes on a script's terminal escapes (M25): they could
// hide or forge lines of it.
func TestReportCleansScriptOutput(t *testing.T) {
	f, _, out, _ := mixedRun(t)
	if strings.ContainsRune(out, 0x1b) {
		t.Error("the text report contains an escape character")
	}
	data, _ := os.ReadFile(f.jsonFile)
	if strings.Contains(string(data), `\u001b`) {
		t.Error("the JSON report contains an escape character")
	}
}

// An environment error: no text report (stderr says it), but the JSON says
// what happened, for CI.
func TestJSONReportOnAnEnvironmentError(t *testing.T) {
	f := newFake()
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"})
	f.npmExit = 1
	f.jsonFile = filepath.Join(t.TempDir(), "r.json")
	o, out, _ := f.run(t)
	if o != EnvError || strings.Contains(out, "guardpm ci report") {
		t.Fatalf("outcome %v\n%s", o, out)
	}
	data, err := os.ReadFile(f.jsonFile)
	if err != nil {
		t.Fatal(err)
	}
	var rep report.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Result != report.Error || rep.ExitCode != 2 || !strings.Contains(rep.Error, "npm ci --ignore-scripts` failed with exit code 1") {
		t.Errorf("JSON %+v", rep)
	}
}

// A JSON file that can't be written turns success into an error: CI would
// otherwise read a stale one.
func TestJSONReportWriteFailure(t *testing.T) {
	f := newFake()
	f.project(nil, pkgSpec{name: "a", version: "1.0.0"})
	f.jsonFile = filepath.Join(t.TempDir(), "missing-folder", "r.json")
	o, _, errOut := f.run(t)
	if o != EnvError || !strings.Contains(errOut, "writing the JSON report") {
		t.Fatalf("outcome %v\n%s", o, errOut)
	}
}
