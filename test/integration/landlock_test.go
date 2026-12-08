//go:build integration

package integration

import (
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
if /usr/bin/id >/dev/null 2>&1; then echo id=ran; else echo id=denied; fi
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
		"id":      "denied",                          // a system program that isn't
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
		"id":      "denied", // still nothing else on the system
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
	} {
		t.Run(tt.fixture, func(t *testing.T) {
			b, _, _ := newBuilder(t)
			proj := b.Project(harness.ProjectSpec{Deps: []string{tt.fixture}})

			r := b.Guardpm(guardpmBin, proj, nil, "ci")
			if r.Code != 1 {
				t.Fatalf("deny-all: exit %d, want 1\nstdout: %s\nstderr: %s", r.Code, r.Stdout, r.Stderr)
			}
			mustContain(t, r.Stdout, tt.fixture+"@1.0.0", "(it tried to execute ", tt.tried+") → needs approval")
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
			warned := strings.Contains(r.Stdout, "Warning: "+tt.fixture+" may both reach the network and run files from its own folder")
			if wantWarning := slices.Contains(tt.approve, "--exec-own") && slices.Contains(tt.approve, "--net"); warned != wantWarning {
				t.Errorf("warning shown = %v, want %v\n%s", warned, wantWarning, r.Stdout)
			}
		})
	}
}
