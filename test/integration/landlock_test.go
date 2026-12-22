//go:build integration

package integration

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yashraghav25/guardpm/internal/allow"

	"github.com/yashraghav25/guardpm/test/harness"
)

// Milestone M17: Landlock's program and write rules inside the real inner
// sandbox, with the allowlist the shim builds (spec D7).

const landlockScript = `
cat /dev/null && echo cat=ran
node -e 0 && echo node=ran
if /usr/bin/whoami >/dev/null 2>&1; then echo other=ran; else echo other=denied; fi
cp /usr/bin/cat ./mycat
if ./mycat /dev/null 2>/dev/null; then echo dropped=ran; else echo dropped=denied; fi
printf '#!/bin/sh\necho own-script-ran\n' > own.sh 2>/dev/null || echo '#!/bin/sh' > own.sh
chmod +x own.sh
if ./own.sh >/dev/null 2>&1; then echo own=ran; else echo own=denied; fi
sh ./own.sh >/dev/null && echo shown=ran
echo x > /dev/null && echo devnull=ok
echo x > /tmp/f && echo tmp=ok
mkdir -p d1 d2 && echo y > d1/f && mv d1/f d2/f && echo rename=ok
echo z > d1/g && node -e "require('fs').renameSync('d1/g', 'd2/g')" && echo noderename=ok
exit 0
`

func landlockRun(t *testing.T, g allow.Grants) map[string]string {
	t.Helper()
	e := newInnerEnv(t, "writes-own-dir")
	r, out, stderr := e.runWith("writes-own-dir", landlockScript, 30*time.Second, e.rules("writes-own-dir", g))
	if r.ExitCode != 0 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", r.ExitCode, out, stderr)
	}
	kv := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			kv[k] = v
		}
	}
	return kv
}

func checkKV(t *testing.T, kv, want map[string]string) {
	t.Helper()
	for k, v := range want {
		if kv[k] != v {
			t.Errorf("%s = %q, want %q (all: %v)", k, kv[k], v, kv)
		}
	}
}

func TestLandlockDenyAll(t *testing.T) {
	checkKV(t, landlockRun(t, allow.Grants{}), map[string]string{
		"cat": "ran", "node": "ran", // on the default list
		"other":   "denied",                          // a system program that isn't (whoami)
		"dropped": "denied",                          // a copy of an allowed program is another file
		"own":     "denied",                          // its own files don't run without --exec-own...
		"shown":   "ran",                             // ...but `sh ./script` does (M2 P3f)
		"devnull": "ok", "tmp": "ok", "rename": "ok", // writes it needs (M2 T2; renames need ABI 2)
		// mv falls back to copying when Landlock refuses a rename (EXDEV);
		// node doesn't, so this is what catches a missing REFER right.
		"noderename": "ok",
	})
}

func TestLandlockExecOwnFiles(t *testing.T) {
	checkKV(t, landlockRun(t, allow.Grants{ExecOwnFiles: true}), map[string]string{
		"other":   "denied", // still nothing else on the system
		"dropped": "ran",    // anything in its own folder, a dropped binary included: hence the D7 warning
		"own":     "ran",
	})
}

// Through guardpm ci: deny-all blocks the package and says what it tried to
// execute and which grant would allow it; after that approve, it runs. One
// project each: npm stops at the first failing script.
func TestCIGrantsUnlockWhatScriptsNeed(t *testing.T) {
	for _, tt := range []struct {
		fixture string
		tried   string // the end of the refused program's path
		hint    string
		approve []string
		built   string // a file only a successful run creates
	}{
		{"native-addon", "node-gyp-bin/node-gyp", "guardpm approve native-addon --build-tools",
			[]string{"--build-tools"}, "node_modules/native-addon/build/Release/addon.node"},
		{"runs-own-script", "runs-own-script/install.sh", "guardpm approve runs-own-script --exec-own",
			[]string{"--exec-own", "--net", "downloads.guardpm.test"}, "node_modules/runs-own-script/.probe/install.json"},
		// M17c: a system program off the default list, granted by name.
		{"needs-program", "bin/nl", "guardpm approve needs-program --allow-program nl",
			[]string{"--allow-program", "nl"}, "node_modules/needs-program/.probe/postinstall.json"},
	} {
		t.Run(tt.fixture, func(t *testing.T) {
			b, _, _ := newBuilder(t)
			proj := b.Project(harness.ProjectSpec{Deps: []string{tt.fixture}})

			r := b.Guardpm(guardpmBin, proj, nil, "ci")
			if r.Code != 1 {
				t.Fatalf("deny-all: exit %d, want 1\nstdout: %s\nstderr: %s", r.Code, r.Stdout, r.Stderr)
			}
			// The report says what it tried, and suggests the grant that
			// unlocks it below (M25).
			mustContain(t, r.Stdout, tt.fixture+"@1.0.0 (new): its install scripts failed with no permissions.", "It tried to execute ", tt.tried+".",
				"If you trust it and it needs that, approve it: "+tt.hint)
			mustContain(t, r.Stderr, tt.hint)
			if _, err := os.Stat(filepath.Join(proj, tt.built)); !os.IsNotExist(err) {
				t.Fatalf("%s exists: it ran without the grant", tt.built)
			}
			if data := harness.Policy(t, proj); data != nil && strings.Contains(string(data), `"`+tt.fixture+`"`) {
				t.Errorf("%s was pinned although it failed:\n%s", tt.fixture, data)
			}

			if r := b.Guardpm(guardpmBin, proj, nil, append([]string{"approve", tt.fixture}, tt.approve...)...); r.Code != 0 {
				t.Fatalf("approve: exit %d\n%s", r.Code, r.Stderr)
			}
			r = b.Guardpm(guardpmBin, proj, nil, "ci")
			if r.Code != 0 {
				t.Fatalf("approved: exit %d\nstdout: %s\nstderr: %s", r.Code, r.Stdout, r.Stderr)
			}
			if _, err := os.Stat(filepath.Join(proj, tt.built)); err != nil {
				t.Errorf("%s: %v", tt.built, err)
			}
			// D7: the report flags execOwnFiles together with network access.
			flat := strings.Join(strings.Fields(r.Stdout), " ")
			warned := strings.Contains(flat, "- "+tt.fixture+"@1.0.0 may both reach the network and run files from its own folder")
			if wantWarning := slices.Contains(tt.approve, "--exec-own") && slices.Contains(tt.approve, "--net"); warned != wantWarning {
				t.Errorf("warning shown = %v, want %v\n%s", warned, wantWarning, r.Stdout)
			}
		})
	}
}

// M17b: under deny-all, every program on the default list starts (exit 126
// is the shell's "found but not allowed to run"), and every tool that must
// never run is refused.
func TestDefaultProgramsRunAndNeverProgramsDont(t *testing.T) {
	e := newInnerEnv(t, "writes-own-dir")
	rules := e.rules("writes-own-dir", allow.Grants{})

	var script strings.Builder
	var listed []string
	for _, p := range rules.Exec {
		if strings.Contains(filepath.Base(p), "ld-linux") || (allow.OS{}).IsDir(p) {
			continue // the loader, which isn't a program of its own
		}
		listed = append(listed, p)
		fmt.Fprintf(&script, "%q </dev/null >/dev/null 2>&1; echo \"ran %s=$?\"\n", p, p)
	}
	// allow.Never, plus a list kept here on purpose: one edit that moves a
	// tool from Never to Default must still fail this test.
	names := []string{"curl", "wget", "nc", "ssh", "git", "bash", "python3", "perl", "gawk", "sudo", "su"}
	for name := range allow.Never {
		if name == "npm" {
			continue // never a grant, but it runs: `node npm-cli.js` always could
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	var never []string
	for _, name := range names {
		for _, dir := range []string{"/usr/local/bin", "/usr/bin", "/bin"} {
			if p, err := filepath.EvalSymlinks(filepath.Join(dir, name)); err == nil {
				if slices.Contains(never, p) {
					break // awk and gawk, say, are one file
				}
				never = append(never, p)
				fmt.Fprintf(&script, "%q </dev/null >/dev/null 2>&1; echo \"never %s=$?\"\n", p, p)
				break
			}
		}
	}
	script.WriteString("exit 0\n")
	r, out, stderr := e.runWith("writes-own-dir", script.String(), 60*time.Second, rules)
	if r.ExitCode != 0 {
		t.Fatalf("exit %d\nstderr: %s", r.ExitCode, stderr)
	}
	codes := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if _, rest, ok := strings.Cut(line, " "); ok {
			if k, v, ok := strings.Cut(rest, "="); ok {
				codes[k] = v
			}
		}
	}
	for _, p := range listed {
		if codes[p] == "126" || codes[p] == "" {
			t.Errorf("%s is on the default list but couldn't run (exit %q)", p, codes[p])
		}
	}
	for _, p := range never {
		if codes[p] != "126" {
			t.Errorf("%s must never run, but exited %q", p, codes[p])
		}
	}
	// The tools M17b added are really there on these Ubuntu images.
	for _, name := range []string{"touch", "sleep", "head", "tail", "printf", "basename", "sha256sum"} {
		if !slices.ContainsFunc(listed, func(p string) bool { return filepath.Base(p) == name }) {
			t.Errorf("%s isn't on the resolved list: %v", name, listed)
		}
	}
	if len(never) < 5 {
		t.Errorf("only %d never-allowed tools found to check: %v", len(never), never)
	}
	t.Logf("%d default programs ran; %d never-allowed tools were refused", len(listed), len(never))
}
