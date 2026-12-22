//go:build integration

package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/test/harness"
)

const writeRan = `require("fs").writeFileSync("ran.txt", "yes")`

func ran(proj, pkg string) bool {
	_, err := os.Stat(filepath.Join(proj, "node_modules", pkg, "ran.txt"))
	return err == nil
}

// Like bcrypt with node-gyp-build.
func TestCIRunsADependencysScriptCommand(t *testing.T) {
	b, _, _ := newBuilder(t)
	tool := b.GeneratePackage("tool", map[string]any{"bin": map[string]string{"build-it": "cli.js"}},
		map[string]string{"cli.js": "#!/usr/bin/env node\n" + writeRan + "\n"})
	b.GeneratePackage("uses-tool", map[string]any{
		"scripts": map[string]string{"install": "build-it"}, "dependencies": map[string]string{"tool": "file:" + tool},
	}, nil)
	proj := b.Project(harness.ProjectSpec{Deps: []string{"uses-tool"}})
	r := b.Guardpm(guardpmBin, proj, nil, "ci")
	if r.Code != 0 || !ran(proj, "uses-tool") {
		t.Fatalf("exit %d, want 0 with no approval\n%s\n%s", r.Code, r.Stdout, r.Stderr)
	}
}

// Like esbuild and its platform package; and like bun, which hides the error.
func TestCIDependencysProgramNeedsExecDeps(t *testing.T) {
	elf, err := os.ReadFile("/usr/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ name, onError, want string }{
		{"reported", "throw e", "If you trust it and it needs that, approve it: guardpm approve needs-binary --exec-deps"},
		{"hidden", `throw new Error("failed to install")`, "If you trust it and it needs that, approve it: guardpm approve needs-binary --exec-deps"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b, _, _ := newBuilder(t)
			platform := b.GeneratePackage("platform", nil, map[string]string{"bin/tool": string(elf)})
			b.GeneratePackage("needs-binary", map[string]any{
				"scripts":              map[string]string{"postinstall": "node install.js"},
				"optionalDependencies": map[string]string{"platform": "file:" + platform},
			}, map[string]string{"install.js": `try { require("child_process").execFileSync(require.resolve("platform/bin/tool")) } catch (e) { ` + tt.onError + " }\n" + writeRan})
			proj := b.Project(harness.ProjectSpec{Deps: []string{"needs-binary"}})
			r := b.Guardpm(guardpmBin, proj, nil, "ci")
			if r.Code != 1 || ran(proj, "needs-binary") {
				t.Fatalf("exit %d, want 1 without the grant\n%s\n%s", r.Code, r.Stdout, r.Stderr)
			}
			mustContain(t, r.Stdout, tt.want)
			if r := b.Guardpm(guardpmBin, proj, nil, "approve", "needs-binary", "--exec-deps"); r.Code != 0 {
				t.Fatalf("approve: %s", r.Stderr)
			}
			if pol := harness.Policy(t, proj); !strings.Contains(string(pol), `"execDependencies": true`) {
				t.Errorf("policy:\n%s", pol)
			}
			if r := b.Guardpm(guardpmBin, proj, nil, "ci"); r.Code != 0 || !ran(proj, "needs-binary") {
				t.Fatalf("approved: exit %d\n%s\n%s", r.Code, r.Stdout, r.Stderr)
			}
		})
	}
}

func TestCIScriptsKnowTheDistribution(t *testing.T) {
	want, err := os.ReadFile("/etc/os-release")
	if err != nil {
		t.Skip("this machine has no /etc/os-release")
	}
	b, _, _ := newBuilder(t)
	b.Generate("asks-distro", map[string]string{"postinstall": "cat /etc/os-release > ran.txt"})
	proj := b.Project(harness.ProjectSpec{Deps: []string{"asks-distro"}})
	if r := b.Guardpm(guardpmBin, proj, nil, "ci"); r.Code != 0 {
		t.Fatalf("exit %d\n%s", r.Code, r.Stdout)
	}
	if got, _ := os.ReadFile(filepath.Join(proj, "node_modules/asks-distro/ran.txt")); string(got) != string(want) {
		t.Errorf("os-release inside the sandbox: %q", got)
	}
}

// Like keytar's "prebuild-install || npm run build".
func TestCINestedNpmRun(t *testing.T) {
	b, _, _ := newBuilder(t)
	b.Generate("builds-itself", map[string]string{"install": "npm run build", "build": "node -e '" + writeRan + "'"})
	proj := b.Project(harness.ProjectSpec{Deps: []string{"builds-itself"}})
	if r := b.Guardpm(guardpmBin, proj, nil, "ci"); r.Code != 0 || !ran(proj, "builds-itself") {
		t.Fatalf("exit %d\n%s\n%s", r.Code, r.Stdout, r.Stderr)
	}
}

// Like puppeteer, which only warns.
func TestCIWarnsWhenAHomeFolderDownloadIsSwallowed(t *testing.T) {
	b, _, _ := newBuilder(t)
	b.Generate("warns-only", map[string]string{"postinstall": `node -e 'try { require("fs").mkdirSync(require("os").homedir() + "/.cache/browser", {recursive: true}) } catch (e) { console.warn("download failed", e) }'`})
	proj := b.Project(harness.ProjectSpec{Deps: []string{"warns-only"}})
	r := b.Guardpm(guardpmBin, proj, nil, "ci")
	if r.Code != 0 {
		t.Fatalf("exit %d\n%s", r.Code, r.Stdout)
	}
	mustContain(t, r.Stdout, "Warnings: - warns-only@1.0.0 passed, but couldn't write to ~/.cache")
}

// Like cypress and playwright.
func TestCIExplainsAHomeFolderDownload(t *testing.T) {
	b, _, _ := newBuilder(t)
	b.Generate("caches-at-home", map[string]string{"postinstall": `node -e 'require("fs").mkdirSync(require("os").homedir() + "/.cache/browser", {recursive: true})'`})
	proj := b.Project(harness.ProjectSpec{Deps: []string{"caches-at-home"}})
	r := b.Guardpm(guardpmBin, proj, nil, "ci")
	if r.Code != 1 {
		t.Fatalf("exit %d\n%s", r.Code, r.Stdout)
	}
	mustContain(t, r.Stdout, "in your home folder. Install scripts only get a read-only decoy home, so no approval makes this work.",
		`set "allowScripts": {"caches-at-home": false} in package.json`)
}

func TestCINestedNpmGetsNoNetwork(t *testing.T) {
	b, _, _ := newBuilder(t)
	b.Generate("npm-downloads", map[string]string{"install": "npm view ms version"})
	proj := b.Project(harness.ProjectSpec{Deps: []string{"npm-downloads"}})
	r := b.Guardpm(guardpmBin, proj, nil, "ci")
	if r.Code != 1 {
		t.Fatalf("exit %d\n%s", r.Code, r.Stdout)
	}
	mustContain(t, r.Stdout, "It tried to contact registry.npmjs.org.")
}
