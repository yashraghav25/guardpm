package allow

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fakeFS: links (symlinks), files (executables, with their ELF loader;
// "" for scripts and static binaries), dirs.
type fakeFS struct {
	links map[string]string
	files map[string]string
	dirs  map[string]bool
	setid map[string]bool

	shebangs map[string]string
}

func (f fakeFS) Realpath(p string) (string, error) {
	for range 10 {
		if t, ok := f.links[p]; ok {
			if !filepath.IsAbs(t) {
				t = filepath.Join(filepath.Dir(p), t) // relative, like npm's .bin links
			}
			p = t
			continue
		}
		if _, ok := f.files[p]; ok || f.dirs[p] {
			return p, nil
		}
		return "", errors.New("no such file: " + p)
	}
	return "", errors.New("too many links")
}
func (f fakeFS) IsExecutableFile(p string) bool { _, ok := f.files[p]; return ok }
func (f fakeFS) IsDir(p string) bool            { return f.dirs[p] }
func (f fakeFS) IsSetID(p string) bool          { return f.setid[p] }
func (f fakeFS) Interpreter(p string) (string, error) {
	return f.files[p], nil
}

func (f fakeFS) Shebang(p string) string { return f.shebangs[p] }
func (f fakeFS) List(dir string) []string {
	var out []string
	for p := range f.links {
		if filepath.Dir(p) == dir {
			out = append(out, filepath.Base(p))
		}
	}
	slices.Sort(out)
	return out
}

const loader = "/lib64/ld-linux-x86-64.so.2"
const realLoader = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"

// ubuntu is a system like the CI runners: node outside /usr, programs in
// /usr/bin reached through /bin and /etc/alternatives.
func ubuntu() fakeFS {
	f := fakeFS{
		links: map[string]string{
			loader:                            realLoader,
			"/usr/bin/sh":                     "/usr/bin/dash",
			"/bin/sh":                         "/usr/bin/dash",
			"/usr/bin/cc":                     "/etc/alternatives/cc",
			"/etc/alternatives/cc":            "/usr/bin/x86_64-linux-gnu-gcc-13",
			"/usr/bin/gcc":                    "/usr/bin/x86_64-linux-gnu-gcc-13",
			"/usr/bin/which":                  "/usr/bin/which.debianutils",
			"/opt/node/bin/npm":               "/opt/node/lib/node_modules/npm/bin/npm-cli.js",
			"/app/node_modules/.bin/node-gyp": "../node-gyp/bin/node-gyp.js",
		},
		files: map[string]string{
			realLoader:                         "",
			"/opt/node/bin/node":               loader,
			"/usr/bin/dash":                    loader,
			"/usr/bin/cat":                     loader,
			"/usr/bin/env":                     loader,
			"/usr/bin/which.debianutils":       "", // a sh script
			"/usr/bin/x86_64-linux-gnu-gcc-13": loader,
			"/usr/bin/make":                    loader,
			"/usr/bin/curl":                    loader, // installed, never allowed
			"/opt/node/lib/node_modules/npm/bin/npm-cli.js": "",
			"/app/node_modules/node-gyp/bin/node-gyp.js":    "",
			"/app/node_modules/.bin/cat":                    "", // a package's own "cat": never allowed
		},
		dirs: map[string]bool{
			"/usr/libexec/gcc": true,
			"/opt/node/lib/node_modules/npm/node_modules/@npmcli/run-script/lib/node-gyp-bin": true,
			"/app/node_modules/esbuild": true,
		},
	}
	return f
}

var layout = Layout{NodeDir: "/opt/node/bin", ProjectDir: "/app", PackageDir: "/app/node_modules/esbuild"}

func TestDenyAll(t *testing.T) {
	r, err := For(ubuntu(), Grants{}, layout)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/opt/node/bin/node", "/usr/bin/dash", "/usr/bin/cat", "/usr/bin/env", "/usr/bin/which.debianutils", realLoader}
	if !slices.Equal(r.Exec, want) {
		t.Errorf("exec =\n %v\nwant\n %v", r.Exec, want)
	}
	if !slices.Equal(r.Write, []string{"/app/node_modules/esbuild", "/tmp", "/dev/null"}) {
		t.Errorf("write = %v", r.Write)
	}
	for _, p := range []string{"/usr/bin/curl", "/usr/bin/x86_64-linux-gnu-gcc-13", "/usr/bin/make", "/app/node_modules/esbuild/install.sh", "/app/node_modules/.bin/cat", "/usr/libexec/gcc/cc1"} {
		if r.Covers(p) {
			t.Errorf("deny-all allows %s", p)
		}
	}
}

func TestBuildTools(t *testing.T) {
	r, err := For(ubuntu(), Grants{BuildTools: true}, layout)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{
		"/usr/bin/x86_64-linux-gnu-gcc-13", // gcc and cc, through /etc/alternatives
		"/usr/bin/make",
		"/usr/libexec/gcc/x86_64-linux-gnu/13/cc1", // beneath gcc's own folder
		"/opt/node/lib/node_modules/npm/node_modules/@npmcli/run-script/lib/node-gyp-bin/node-gyp",
		"/app/node_modules/node-gyp/bin/node-gyp.js",
	} {
		if !r.Covers(p) {
			t.Errorf("--build-tools doesn't allow %s", p)
		}
	}
	if r.Covers("/usr/bin/curl") || r.Covers("/app/node_modules/esbuild/install.sh") {
		t.Error("--build-tools allows more than build tools")
	}
	if n := strings.Count(strings.Join(r.Exec, "\n"), "x86_64-linux-gnu-gcc-13"); n != 1 {
		t.Errorf("gcc listed %d times", n)
	}
}

func TestExecOwnFiles(t *testing.T) {
	r, err := For(ubuntu(), Grants{ExecOwnFiles: true}, layout)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Covers("/app/node_modules/esbuild/install.sh") || !r.Covers("/app/node_modules/esbuild/bin/tool") {
		t.Error("--exec-own doesn't allow the package's own files")
	}
	for _, p := range []string{"/app/node_modules/esbuild-evil/x", "/app/node_modules/other/x", "/app/node_modules/esbuild"} {
		if p != layout.PackageDir && r.Covers(p) {
			t.Errorf("--exec-own allows %s", p)
		}
	}
}

func TestRequiredPrograms(t *testing.T) {
	f := ubuntu()
	delete(f.files, "/opt/node/bin/node")
	if _, err := For(f, Grants{}, layout); err == nil || !strings.Contains(err.Error(), "can't find node") {
		t.Errorf("err = %v", err)
	}
	f = ubuntu()
	delete(f.files, realLoader)
	if _, err := For(f, Grants{}, layout); err == nil || !strings.Contains(err.Error(), "loader") {
		t.Errorf("a missing loader: err = %v", err)
	}
}

// Programs come from the system folders, never from a package: a "cat" a
// package puts on PATH through node_modules/.bin stays unrunnable.
func TestOnlySystemFolders(t *testing.T) {
	f := ubuntu()
	delete(f.files, "/usr/bin/cat")
	r, err := For(f, Grants{}, layout)
	if err != nil {
		t.Fatal(err)
	}
	if r.Covers("/app/node_modules/.bin/cat") || slices.ContainsFunc(r.Exec, func(p string) bool { return strings.Contains(p, "node_modules") }) {
		t.Errorf("exec = %v", r.Exec)
	}
}

func TestCovers(t *testing.T) {
	r := Rules{Exec: []string{"/usr/bin/cat", "/opt/pkg"}}
	for p, want := range map[string]bool{
		"/usr/bin/cat": true, "/usr/bin/cat2": false, "/usr/bin/ca": false,
		"/opt/pkg": true, "/opt/pkg/x": true, "/opt/pkg2/x": false, "/opt": false,
	} {
		if r.Covers(p) != want {
			t.Errorf("Covers(%s) = %v", p, !want)
		}
	}
}

// withPrograms adds what the M17c tests need to the fake system: a harmless
// program off the default list, and forbidden programs under other names.
func withPrograms() fakeFS {
	f := ubuntu()
	f.files["/usr/bin/whoami"] = loader
	f.files["/usr/bin/nc.openbsd"] = loader
	f.links["/usr/bin/nc"] = "/usr/bin/nc.openbsd"
	f.links["/usr/bin/fetchit"] = "/usr/bin/nc.openbsd" // nc under a harmless-looking name
	f.links["/usr/bin/mycc"] = "/usr/bin/x86_64-linux-gnu-gcc-13"
	f.files["/usr/bin/python3.12"] = loader
	f.links["/usr/bin/python3"] = "/usr/bin/python3.12"
	f.links["/usr/bin/snake"] = "/usr/bin/python3.12"
	f.files["/usr/bin/sudo"] = loader
	f.files["/usr/bin/pingish"] = loader
	f.setid = map[string]bool{"/usr/bin/sudo": true, "/usr/bin/pingish": true}
	f.files["/usr/libexec/gcc/x86_64-linux-gnu/13/cc1"] = loader
	f.links["/usr/bin/cc1"] = "/usr/libexec/gcc/x86_64-linux-gnu/13/cc1"
	return f
}

func TestClassify(t *testing.T) {
	f := withPrograms()
	for p, want := range map[string]struct {
		kind Kind
		name string
	}{
		"/app/node_modules/esbuild/install.sh":     {OwnFile, ""},
		"/usr/bin/x86_64-linux-gnu-gcc-13":         {BuildTool, ""},
		"/usr/libexec/gcc/x86_64-linux-gnu/13/cc1": {BuildTool, ""},
		"/usr/bin/whoami":                          {Program, "whoami"},
		"/usr/bin/curl":                            {Forbidden, ""},
		"/usr/bin/nc.openbsd":                      {Forbidden, ""},
		"/usr/bin/python3.12":                      {BuildTool, ""}, // python3: only --build-tools (gyp) allows it
		"/usr/bin/sudo":                            {Forbidden, ""},
		"/app/node_modules/other/install.sh":       {Other, ""},
	} {
		if k, name := Classify(f, layout, p); k != want.kind || name != want.name {
			t.Errorf("Classify(%s) = %v %q, want %v %q", p, k, name, want.kind, want.name)
		}
	}
}

// The M17c review focus at run time: a granted name is judged by the file it
// stands for, so no alias reaches a forbidden program.
func TestCheckProgram(t *testing.T) {
	f := withPrograms()
	if p, err := CheckProgram(f, layout.NodeDir, "whoami"); err != nil || p != "/usr/bin/whoami" {
		t.Errorf("whoami: %q, %v", p, err)
	}
	for name, want := range map[string]string{
		"curl":       "can't be granted (network)",
		"fetchit":    "is nc, which can't be granted",
		"snake":      "is python3, which can't be granted",
		"mycc":       "which can't be granted",
		"cc1":        "is part of the compiler",
		"sudo":       "can't be granted (privileges)",
		"pingish":    "setuid or setgid",
		"/bin/true":  "not a program name",
		"../bin/cat": "not a program name",
		"":           "not a program name",
	} {
		if _, err := CheckProgram(f, layout.NodeDir, name); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: err = %v, want %q", name, err, want)
		}
	}
	if _, err := CheckProgram(f, layout.NodeDir, "jq"); !errors.Is(err, ErrNotInstalled) {
		t.Errorf("jq: err = %v, want ErrNotInstalled", err)
	}
}

func TestGrantedPrograms(t *testing.T) {
	f := withPrograms()
	r, err := For(f, Grants{Programs: []string{"whoami", "jq"}}, layout)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Covers("/usr/bin/whoami") || !slices.Equal(r.Missing, []string{"jq"}) {
		t.Errorf("exec %v, missing %v", r.Exec, r.Missing)
	}
	if r.Covers("/usr/bin/nc.openbsd") || r.Covers("/usr/bin/curl") {
		t.Error("a program grant allowed more than the program")
	}
	// Fail closed: a grant that turns out to be a forbidden program (say, a
	// hand-edited plan, or a machine where the name is an alias) stops the
	// script instead of being skipped.
	for _, name := range []string{"fetchit", "sudo", "curl"} {
		if _, err := For(f, Grants{Programs: []string{"whoami", name}}, layout); err == nil {
			t.Errorf("a grant for %s didn't stop the script", name)
		}
	}
	// Without the grant, whoami isn't allowed.
	if r, _ := For(f, Grants{}, layout); r.Covers("/usr/bin/whoami") {
		t.Error("whoami allowed without a grant")
	}
}

// M17b: the default list and the never list must never meet, and build
// tools stay a separate grant.
func TestListsDontOverlap(t *testing.T) {
	seen := map[string]bool{}
	for _, name := range Default {
		if seen[name] {
			t.Errorf("%s is listed twice", name)
		}
		seen[name] = true
		if why, ok := Never[name]; ok {
			t.Errorf("%s is on the default list but must never run (%s)", name, why)
		}
		if slices.Contains(BuildTools, name) {
			t.Errorf("%s is both a default program and a build tool", name)
		}
	}
	for _, name := range BuildTools {
		if why, ok := Never[name]; ok && name != "python3" {
			t.Errorf("build tool %s is on the never list (%s)", name, why)
		}
	}
	for name, why := range Never {
		if why == "" {
			t.Errorf("%s has no reason", name)
		}
	}
}

// A setuid or setgid file is never an executable as far as the allowlist
// is concerned, whatever its name.
func TestSetIDFilesAreNeverAllowed(t *testing.T) {
	dir := t.TempDir()
	for name, mode := range map[string]os.FileMode{
		"plain": 0o755, "setuid": 0o755 | os.ModeSetuid, "setgid": 0o755 | os.ModeSetgid, "noexec": 0o644,
	} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		if got, want := (OS{}).IsExecutableFile(p), name == "plain"; got != want {
			t.Errorf("%s (%v): IsExecutableFile = %v, want %v", name, mode, got, want)
		}
	}
	// The real thing, where it's installed.
	for _, p := range []string{"/usr/bin/sudo", "/usr/bin/su", "/usr/bin/passwd"} {
		if fi, err := os.Stat(p); err == nil && fi.Mode()&os.ModeSetuid != 0 && (OS{}).IsExecutableFile(p) {
			t.Errorf("%s is setuid but counts as allowable", p)
		}
	}
}

// mustNeverRun is kept here, apart from allow.Never, on purpose: a single
// edit to allow.go that adds a tool to Default and drops it from Never must
// still fail a test (found by the M17b mutation check).
var mustNeverRun = []string{
	"curl", "wget", "nc", "ncat", "socat", "ssh", "scp", "rsync", "git",
	"bash", "zsh", "python", "python3", "perl", "ruby", "awk", "gawk", "busybox",
	"sudo", "su", "doas", "pkexec", "npm", "npx",
}

func TestDangerousToolsStayOff(t *testing.T) {
	for _, name := range mustNeverRun {
		if slices.Contains(Default, name) {
			t.Errorf("%s is on the default list", name)
		}
		if _, ok := Never[name]; !ok {
			t.Errorf("%s is missing from allow.Never", name)
		}
	}
}

// tools is a project where @x/pkg runs an install script, and so does
// "other", with a dependency nested inside it.
func tools() (fakeFS, Layout) {
	const nm = "/app/node_modules"
	f := ubuntu()
	f.shebangs = map[string]string{}
	bin := func(name, file, shebang string) {
		f.links[nm+"/.bin/"+name] = "../" + file
		p := filepath.Join(nm, file)
		f.files[p], f.shebangs[p] = "", shebang
	}
	bin("node-gyp-build", "node-gyp-build/bin.js", "/usr/bin/env node")
	bin("tool-sh", "tool-sh/run", "/bin/sh")
	bin("tool-bash", "tool-bash/run", "/bin/bash")
	bin("tool-flags", "tool-flags/run", "/usr/bin/env -S node --require=./x.js")
	bin("native", "native/bin/native", "")
	bin("own", "@x/pkg/cli.js", "/usr/bin/env node")
	bin("other", "other/cli.js", "/usr/bin/env node")
	bin("inner", "other/node_modules/inner/cli.js", "/usr/bin/env node")
	bin("outside", "../../elsewhere/cli.js", "/usr/bin/env node")
	for _, d := range []string{"@x/linux-x64", "other", "parent", "@x/pkg", "@x/pkg/node_modules/mine"} {
		f.dirs[nm+"/"+d] = true
	}
	return f, Layout{
		NodeDir: "/opt/node/bin", ProjectDir: "/app", PackageDir: nm + "/@x/pkg",
		BinDirs:     []string{nm + "/@x/pkg/node_modules/.bin", nm + "/.bin"},
		DepDirs:     []string{nm + "/@x/linux-x64", nm + "/other", nm + "/parent", nm + "/not-installed", nm + "/@x/pkg/node_modules/mine"},
		RunningDirs: []string{nm + "/@x/pkg", nm + "/other", nm + "/parent/node_modules/runs"},
	}
}

func TestScriptCommandsNeedNoGrant(t *testing.T) {
	f, l := tools()
	r, err := For(f, Grants{}, l)
	if err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]bool{
		"node-gyp-build/bin.js":           true,
		"tool-sh/run":                     true,
		"other/node_modules/inner/cli.js": true, // read-only for "other" too
		"tool-bash/run":                   false,
		"tool-flags/run":                  false,
		"native/bin/native":               false,
		"@x/pkg/cli.js":                   false, // its own script can rewrite it: --exec-own
		"other/cli.js":                    false, // other's script can rewrite it
	} {
		if got := r.Covers("/app/node_modules/" + file); got != want {
			t.Errorf("%s: allowed %v, want %v", file, got, want)
		}
	}
	if npm := "/opt/node/lib/node_modules/npm/bin/npm-cli.js"; r.Covers(npm) {
		t.Error("npm is allowed without being a node script")
	} else {
		f.shebangs[npm] = "/usr/bin/env node"
		if r, _ := For(f, Grants{}, l); !r.Covers(npm) {
			t.Error("npm isn't allowed")
		}
	}
	if r.Covers("/elsewhere/cli.js") {
		t.Error("a .bin link out of node_modules is allowed")
	}
}

func TestExecDeps(t *testing.T) {
	f, l := tools()
	platform := "/app/node_modules/@x/linux-x64/bin/tool"
	if r, _ := For(f, Grants{}, l); r.Covers(platform) {
		t.Error("a dependency's binary is allowed without the grant")
	}
	r, err := For(f, Grants{ExecDeps: true}, l)
	if err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]bool{
		"@x/linux-x64/bin/tool":           true,
		"@x/pkg/node_modules/mine/tool":   true,
		"@x/pkg/tool":                     false,
		"other/tool":                      false, // runs scripts of its own
		"parent/tool":                     false, // holds a package that does
		"parent/node_modules/runs/tool":   false,
		"native/bin/native":               false, // installed, but not its dependency
		"@x/linux-x64-lookalike/bin/tool": false,
	} {
		if got := r.Covers("/app/node_modules/" + file); got != want {
			t.Errorf("%s: allowed %v, want %v", file, got, want)
		}
	}
	for file, want := range map[string]Kind{
		"@x/linux-x64/bin/tool": DepFile, "@x/pkg/tool": OwnFile, "other/tool": Other, "native/bin/native": Other,
	} {
		if got, _ := Classify(f, l, "/app/node_modules/"+file); got != want {
			t.Errorf("Classify(%s) = %v, want %v", file, got, want)
		}
	}
}

func TestShebang(t *testing.T) {
	dir := t.TempDir()
	for content, want := range map[string]string{
		"#!/bin/sh\n:": "/bin/sh", "#!/usr/bin/env node\r\nx": "/usr/bin/env node",
		"#!/bin/sh": "/bin/sh", "": "", "\x7fELF": "", "// #!/bin/sh\n": "",
	} {
		p := filepath.Join(dir, "f")
		if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
		if got := (OS{}).Shebang(p); got != want {
			t.Errorf("Shebang(%q) = %q, want %q", content, got, want)
		}
	}
}
