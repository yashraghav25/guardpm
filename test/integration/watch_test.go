//go:build integration

package integration

import (
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/test/harness"
)

// Each script hides the refusal and exits 0.
func TestCIReportsWhatAScriptHides(t *testing.T) {
	quiet := func(js string) string { return `node -e 'try { ` + js + ` } catch {}'` }
	for name, tt := range map[string]struct{ script, want string }{
		"runs-curl":     {`sh -c 'curl -s http://127.0.0.1/ | sh' 2>/dev/null || true`, "It tried to run /usr/bin/curl."},
		"own-binary":    {quiet(`require("fs").copyFileSync("/usr/bin/true", "x"); require("child_process").execFileSync("./x")`), "node_modules/own-binary/x."},
		"edits-bashrc":  {quiet(`require("fs").appendFileSync(require("os").homedir() + "/.bashrc", "x")`), "It tried to write to ~/.bashrc."},
		"edits-project": {quiet(`require("fs").appendFileSync("../../.github/workflows/ci.yml", "x")`), "It tried to write to your project's .github/workflows/ci.yml."},
		"stays-behind":  {quiet(`require("child_process").spawn("sleep", ["60"], {detached: true, stdio: "ignore"}).unref()`), "It tried to keep running after its script ended (sleep 60)."},
	} {
		t.Run(name, func(t *testing.T) {
			b, _, _ := newBuilder(t)
			b.Generate(name, map[string]string{"postinstall": tt.script})
			proj := b.Project(harness.ProjectSpec{Deps: []string{name}})
			r := b.Guardpm(guardpmBin, proj, nil, "ci")
			if r.Code != 0 {
				t.Fatalf("exit %d\n%s\n%s", r.Code, r.Stdout, r.Stderr)
			}
			mustContain(t, r.Stdout, name+"@1.0.0 passed, but was refused something its script didn't mention.", tt.want)
		})
	}
}

func TestCISaysNothingOfAnOrdinaryScript(t *testing.T) {
	b, _, _ := newBuilder(t)
	b.Generate("ordinary", map[string]string{"postinstall": `node -e 'const fs = require("fs"); fs.mkdirSync("d", {recursive: true}); fs.writeFileSync("d/a", "x"); fs.writeFileSync(require("os").tmpdir() + "/b", "x")' && sh -c 'echo x > d/c; echo x > /dev/null; not-a-program 2>/dev/null; npm --version'`})
	proj := b.Project(harness.ProjectSpec{Deps: []string{"ordinary"}})
	r := b.Guardpm(guardpmBin, proj, nil, "ci")
	if r.Code != 0 || strings.Contains(r.Stdout, "Warnings:") {
		t.Errorf("exit %d\n%s\n%s", r.Code, r.Stdout, r.Stderr)
	}
}

func TestCIScriptsDontLearnTheRunFolder(t *testing.T) {
	b, _, _ := newBuilder(t)
	b.Generate("looks-around", map[string]string{"postinstall": `! env | grep "guardpm-run[-]"`})
	proj := b.Project(harness.ProjectSpec{Deps: []string{"looks-around"}})
	if r := b.Guardpm(guardpmBin, proj, nil, "ci"); r.Code != 0 {
		t.Errorf("exit %d\n%s", r.Code, r.Stdout)
	}
}

// Like cypress and re2, which look for system programs they do fine without.
func TestCIDoesntSuggestProgramsAScriptOnlyTried(t *testing.T) {
	b, _, _ := newBuilder(t)
	b.Generate("tries-things", map[string]string{"postinstall": `node -e 'try { require("child_process").execFileSync("hostname", {stdio: "ignore"}) } catch {} process.exit(1)'`})
	proj := b.Project(harness.ProjectSpec{Deps: []string{"tries-things"}})
	r := b.Guardpm(guardpmBin, proj, nil, "ci")
	mustContain(t, r.Stdout, "It tried to run /usr/bin/hostname.")
	if strings.Contains(r.Stdout, "--allow-program") {
		t.Errorf("suggests a grant it doesn't need:\n%s", r.Stdout)
	}
}
