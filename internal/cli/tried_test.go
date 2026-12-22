package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/internal/allow"
	"github.com/yashraghav25/guardpm/internal/runplan"
)

func TestTriedToExecute(t *testing.T) {
	wd, bin := t.TempDir(), t.TempDir()
	write := func(p string, mode os.FileMode) string {
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte("#!/bin/sh\n"), mode)
		r, _ := filepath.EvalSymlinks(p)
		return r
	}
	install := write(filepath.Join(wd, "install.sh"), 0o755)
	helper := write(filepath.Join(wd, "bin/helper"), 0o755)
	data := write(filepath.Join(wd, "data.txt"), 0o644)
	curl := write(filepath.Join(bin, "curl"), 0o755)
	cc := write(filepath.Join(bin, "cc"), 0o755)
	allowed := write(filepath.Join(bin, "cat"), 0o755)
	rules := allow.Rules{Exec: []string{allowed}}

	tests := []struct {
		name   string
		output string
		want   []string
	}{
		{"dash, a relative path", "sh: 1: ./install.sh: Permission denied\n", []string{install}},
		{"dash, a name on PATH", "/bin/sh: 1: curl: Permission denied\n", []string{curl}},
		{"bash", "bash: line 1: ./bin/helper: Permission denied\n", []string{helper}},
		{"make", "make: cc: Permission denied\nmake: *** [Makefile:3: all] Error 127\n", []string{cc}},
		{"node", "Error: spawn cc EACCES\n    at ChildProcess._handle.onexit\n", []string{cc}},
		{"node, sync, absolute", "Error: spawnSync " + curl + " EACCES\n", []string{curl}},
		{"several, sorted, once each", "sh: 1: curl: Permission denied\nsh: 1: ./install.sh: Permission denied\nsh: 1: curl: Permission denied\n", []string{install, curl}}, // sorted: wd's temp folder comes first
		{"an allowed program isn't named", "sh: 1: cat: Permission denied\n", nil},
		{"a write refusal isn't an exec", "sh: 1: cannot create " + install + ": Permission denied\ntouch: cannot touch '" + install + "': Permission denied\n", nil},
		{"a file that isn't executable anyway", "sh: 1: ./data.txt: Permission denied\n", nil},
		{"a file that doesn't exist", "sh: 1: ./nope.sh: Permission denied\n", nil},
		{"nothing denied", "Error: something else went wrong\n", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := triedToExecute(tt.output, wd, bin+":relative/dir", rules)
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
	_ = data
}

func TestTail(t *testing.T) {
	tl := &tail{max: 10}
	tl.Write([]byte("0123456789"))
	tl.Write([]byte("abc"))
	if tl.String() != "3456789abc" {
		t.Errorf("tail = %q", tl.String())
	}
}

func TestGrantHint(t *testing.T) {
	for k, want := range map[allow.Kind]string{
		allow.OwnFile:   "guardpm approve esbuild --exec-own",
		allow.BuildTool: "guardpm approve esbuild --build-tools",
		allow.Program:   "guardpm approve esbuild --allow-program whoami",
		allow.Forbidden: "no grant allows it",
		allow.Other:     "only node, sh, basic shell tools and the programs granted to them",
	} {
		if got := grantHint(k, "esbuild", "whoami"); !strings.Contains(got, want) {
			t.Errorf("%v: %q", k, got)
		}
	}
}

// __exec refuses before restricting anything when its arguments are wrong.
func TestExecUsage(t *testing.T) {
	for _, args := range [][]string{
		{"--", "/bin/sh"},                   // no rules
		{"--exec"},                          // no path
		{"--exec", "--", "/bin/sh"},         // "--" isn't a path
		{"--exec", "/usr"},                  // no command
		{"--exec", "/usr", "--"},            // no command
		{"--net", "x", "--", "/bin/sh"},     // unknown flag
		{"--exec", "/usr", "/bin/sh", "-c"}, // no --
	} {
		if code, _, stderr := run(append([]string{"__exec"}, args...)...); code != ExitEnvUsage || !strings.Contains(stderr, "guardpm __exec") {
			t.Errorf("%q: exit %d, stderr %q", args, code, stderr)
		}
	}
}

func TestMayNeed(t *testing.T) {
	project := t.TempDir()
	write := func(rel, content string) string {
		p := filepath.Join(project, "node_modules", rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
		return filepath.Dir(p)
	}
	const elf = "\x7fELF rest"
	plain := write("plain/index.js", "")
	gyp := write("gyp/binding.gyp", "{}")
	program := filepath.Dir(write("platform/bin/tool", elf))
	addon := write("addon/addon.node", elf)
	library := write("library/libx.so.1", elf)
	nested := filepath.Join(project, "node_modules/nested")
	write("nested/node_modules/platform/tool", elf)
	for _, tt := range []struct {
		name, script, wd string
		deps             []string
		perms            runplan.Permissions
		want             []string
	}{
		{"nothing to go on", "node x.js", plain, []string{addon, library, nested}, runplan.Permissions{}, nil},
		{"binding.gyp", "node x.js", gyp, nil, runplan.Permissions{}, []string{"--build-tools"}},
		{"node-gyp in the script", "node check.js && node-gyp rebuild", plain, nil, runplan.Permissions{}, []string{"--build-tools"}},
		{"a program in a dependency", "node x.js", plain, []string{addon, program}, runplan.Permissions{}, []string{"--exec-deps"}},
		{"already granted", "node-gyp rebuild", gyp, []string{program}, runplan.Permissions{BuildTools: true, ExecDeps: true}, nil},
	} {
		if got := mayNeed(tt.script, tt.wd, allow.Layout{ProjectDir: project, DepDirs: tt.deps}, tt.perms); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestHomeWrite(t *testing.T) {
	for output, want := range map[string]string{
		"ENOENT: no such file or directory, mkdir '/home/sandbox/.cache'":               "~/.cache",
		"Error: EROFS: read-only file system, open '/home/sandbox/.npm/x'\n    at open": "~/.npm/x",
		"ENOENT: no such file or directory, open '/home/other/.cache'":                  "",
		"read /home/sandbox/.cache": "",
	} {
		if got := homeWrite(output); got != want {
			t.Errorf("homeWrite(%q) = %q, want %q", output, got, want)
		}
	}
}
