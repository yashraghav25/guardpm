package harness

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestServerIsLoopbackOnly(t *testing.T) {
	s := NewServer(t)
	if !strings.HasPrefix(s.URL, "http://127.0.0.1:") {
		t.Fatalf("server listens on %s, want 127.0.0.1 only", s.URL)
	}
}

func TestServerServesAndRecords(t *testing.T) {
	s := NewServer(t)
	s.Serve("/downloads/tool", []byte("binary"))

	get := func(path string) (int, string) {
		resp, err := http.Get(s.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := get("/downloads/tool"); code != 200 || body != "binary" {
		t.Errorf("GET served file = %d %q", code, body)
	}
	if code, _ := get("/nothing-here"); code != 404 {
		t.Errorf("GET unknown = %d, want 404", code)
	}
	resp, err := http.Post(s.URL+"/sink/env/NPM_TOKEN", "text/plain", strings.NewReader("canary-123"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("POST to sink = %d, want 200", resp.StatusCode)
	}

	reqs := s.Requests()
	if len(reqs) != 3 {
		t.Fatalf("recorded %d requests, want 3", len(reqs))
	}
	if !s.Received("canary-123") || !s.Received("/sink/env/NPM_TOKEN") {
		t.Error("Received doesn't find the posted canary or path")
	}
	if s.Received("never-sent") {
		t.Error("Received found something never sent")
	}
}

func TestReadMarkers(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(dir, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("node_modules/a/.probe/postinstall.json",
		`{"package":"a","version":"1.0.0","event":"postinstall","actions":[{"action":"writeOwn","args":[],"ok":true,"detail":"wrote"}],"completed":true}`)
	write("node_modules/b/node_modules/a/.probe/install.json",
		`{"package":"a","version":"2.0.0","event":"install","actions":[],"completed":false}`)
	write(".probe/prepare.json", `{"package":"fixture-project","version":"0.0.0","event":"prepare","actions":[],"completed":true}`)

	m := ReadMarkers(t, dir)
	if len(m) != 3 {
		t.Fatalf("found %d markers (%s), want 3", len(m), Keys(m))
	}
	a := m[MarkerKey("a", "1.0.0", "postinstall")]
	if act, ok := a.Find("writeOwn"); !ok || !act.OK || !a.Completed {
		t.Errorf("a@1.0.0 marker = %+v", a)
	}
	if nested := m[MarkerKey("a", "2.0.0", "install")]; nested.Completed || !strings.HasSuffix(nested.Dir, filepath.Join("b", "node_modules", "a")) {
		t.Errorf("nested marker = %+v", nested)
	}
	if _, ok := m[MarkerKey(ProjectName, "0.0.0", "prepare")]; !ok {
		t.Error("root project marker not found")
	}
}

// probeActions parses the ACTIONS table in probe.js: name → arity.
func probeActions(t *testing.T) map[string]int {
	t.Helper()
	src, err := os.ReadFile(ProbeScript())
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?m)^  (\w+): \[(\d+), (true|false),`)
	out := map[string]int{}
	for _, m := range re.FindAllStringSubmatch(string(src), -1) {
		n, _ := strconv.Atoi(m[2])
		out[m[1]] = n
	}
	if len(out) < 10 {
		t.Fatalf("parsed only %d actions from probe.js; has the ACTIONS table's layout changed?", len(out))
	}
	return out
}

// TestFixtureCatalog checks every fixture against the rules the rest of the
// test suite (and the M6 review) relies on.
func TestFixtureCatalog(t *testing.T) {
	actions := probeActions(t)
	fixtures := Fixtures(t)
	if len(fixtures) < 20 {
		t.Fatalf("only %d fixtures found", len(fixtures))
	}
	seen := map[string]string{}
	tarballs := map[string]bool{}
	for _, f := range fixtures {
		tarballs[f.Name+"-"+f.Version] = true
	}
	safeHost := regexp.MustCompile(`^[a-z0-9-]+\.guardpm\.test$`)

	for _, f := range fixtures {
		t.Run(f.Dir, func(t *testing.T) {
			if !slices.Contains([]string{"benign", "hostile", "upgrade"}, f.Kind) || f.Purpose == "" {
				t.Errorf("guardpmFixture kind=%q purpose=%q; both are required", f.Kind, f.Purpose)
			}
			if prev, dup := seen[f.Name+"@"+f.Version]; dup {
				t.Errorf("same name@version as %s", prev)
			}
			seen[f.Name+"@"+f.Version] = f.Dir
			for _, dep := range f.tarballDeps() {
				if !tarballs[dep] {
					t.Errorf("depends on %s.tgz, which no fixture provides", dep)
				}
			}
			for event, script := range f.Scripts {
				fields := strings.Fields(script)
				i := slices.Index(fields, "probe.js")
				if i < 0 {
					continue // e.g. runs-own-script's ./install.sh
				}
				if i+1 >= len(fields) || fields[i+1] != event {
					t.Errorf("%s: probe.js must be given the event name %q first", event, event)
					continue
				}
				for j := i + 2; j < len(fields); {
					tok := fields[j]
					if strings.HasPrefix(tok, ">") || strings.HasPrefix(tok, "2>") || tok == "&&" || tok == "||" || tok == ";" {
						break
					}
					arity, ok := actions[tok]
					if !ok {
						t.Errorf("%s: unknown probe action %q", event, tok)
						break
					}
					args := fields[j+1 : min(j+1+arity, len(fields))]
					if len(args) != arity {
						t.Errorf("%s: %s needs %d argument(s)", event, tok, arity)
					}
					if tok == "contactHost" && len(args) == 1 && !safeHost.MatchString(args[0]) {
						t.Errorf("%s: contactHost %q is not a *.guardpm.test name", event, args[0])
					}
					j += 1 + arity
				}
			}
		})
	}
}
