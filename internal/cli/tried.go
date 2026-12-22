package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/yashraghav25/guardpm/internal/allow"
	"github.com/yashraghav25/guardpm/internal/runplan"
	"github.com/yashraghav25/guardpm/internal/sandbox"
	"github.com/yashraghav25/guardpm/internal/watch"
)

// tail keeps the last max bytes written to it.
type tail struct {
	buf []byte
	max int
}

func (t *tail) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if over := len(t.buf) - t.max; over > 0 {
		t.buf = t.buf[over:]
	}
	return len(p), nil
}

func (t *tail) String() string { return string(t.buf) }

// How shells, make and node report an exec Landlock refused (EACCES):
//
//	sh: 1: ./install.sh: Permission denied     (dash, bash, make: "<cmd>: Permission denied")
//	Error: spawn cc EACCES                     (node's child_process)
var (
	shellDenied = regexp.MustCompile(`(?m)(?:^|[\s:])([^\s:'"` + "`" + `]+): Permission denied`)
	spawnDenied = regexp.MustCompile(`spawn(?:Sync)? (\S+) EACCES`)
	// Shells' and tools' wording for a write they couldn't make.
	writeFailure = regexp.MustCompile(`(?i)can(?:no|')t (?:create|open|touch|remove|write)`)
)

// triedToExecute finds the programs a failed script's error output says it
// couldn't run, keeping those that exist and that the rules don't allow: an
// exec Landlock refused. Relative paths are the script's folder's, bare
// names are looked up on the script's PATH (as its shell did). Real paths,
// sorted, without duplicates.
//
// It reads the script's own output, so a script could make it name files
// it never tried; that only changes what the report suggests, never what
// runs.
func triedToExecute(output, wd, path string, rules allow.Rules) []string {
	var names []string
	for _, line := range strings.Split(output, "\n") {
		if writeFailure.MatchString(line) {
			continue // "sh: 1: cannot create x: Permission denied" is a write
		}
		for _, re := range []*regexp.Regexp{shellDenied, spawnDenied} {
			for _, m := range re.FindAllStringSubmatch(line, -1) {
				names = append(names, m[1])
			}
		}
	}
	var out []string
	for _, name := range names {
		p, ok := resolveProgram(name, wd, path)
		if !ok || rules.Covers(p) || slices.Contains(out, p) {
			continue
		}
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

func resolveProgram(name, wd, path string) (string, bool) {
	var candidates []string
	switch {
	case filepath.IsAbs(name):
		candidates = []string{name}
	case strings.Contains(name, "/"):
		candidates = []string{filepath.Join(wd, name)}
	default:
		for _, dir := range filepath.SplitList(path) {
			if filepath.IsAbs(dir) {
				candidates = append(candidates, filepath.Join(dir, name))
			}
		}
	}
	for _, c := range candidates {
		real, err := filepath.EvalSymlinks(c)
		if err != nil {
			continue
		}
		// Executable: a file without an execute bit is "Permission denied"
		// with or without Landlock, so it's no sign of a refused grant.
		if fi, err := os.Stat(real); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0 {
			return real, true
		}
	}
	return "", false
}

// grantHint says what would allow a program the package tried to run, or
// that nothing would.
func grantHint(k allow.Kind, name, program string) string {
	switch k {
	case allow.OwnFile:
		return fmt.Sprintf("files in its own folder run only with `guardpm approve %s --exec-own`", name)
	case allow.DepFile:
		return fmt.Sprintf("files of its dependencies run only with `guardpm approve %s --exec-deps`", name)
	case allow.BuildTool:
		return fmt.Sprintf("compilers and build tools run only with `guardpm approve %s --build-tools`", name)
	case allow.Program:
		return fmt.Sprintf("if it really needs it, `guardpm approve %s --allow-program %s` grants it", name, program)
	case allow.Forbidden:
		return "no grant allows it: network tools, other shells and interpreters, and privileged programs never run in an install script (spec D7)"
	}
	return "install scripts may run only node, sh, basic shell tools and the programs granted to them (spec D7)"
}

// homeWriteFailed is a failed write to the home folder, in node's wording
// ("ENOENT: no such file or directory, mkdir '/home/sandbox/.cache'").
var homeWriteFailed = regexp.MustCompile(`(?:ENOENT|EROFS|EACCES|EPERM): [^\n']*, (?:mkdir|open|copyfile|rename|symlink) '` + sandbox.InsideHome + `(/[^'\n]*)'`)

func homeWrite(output string) string {
	m := homeWriteFailed.FindStringSubmatch(output)
	if m == nil {
		return ""
	}
	return "~" + m[1]
}

// neededFor is the approve flags for the programs the watcher saw refused.
// System programs are left out: scripts try many they do fine without
// (hostname, getconf), and a suggestion shouldn't grant more than is needed.
func neededFor(programs []string, l allow.Layout) []string {
	var out []string
	for _, p := range programs {
		kind, _ := allow.Classify(allow.OS{}, l, p)
		if kind == allow.Program {
			continue
		}
		if flag := grantFlag(kind, ""); flag != "" && !slices.Contains(out, flag) {
			out = append(out, flag)
		}
	}
	return out
}

// mayNeed guesses what a script that failed was refused, when its output
// doesn't say: many catch the error and give up with one of their own
// (bun, and buildcheck's "Unable to detect compiler type").
func mayNeed(script, wd string, l allow.Layout, perms runplan.Permissions) []string {
	var out []string
	_, err := os.Stat(filepath.Join(wd, "binding.gyp"))
	if !perms.BuildTools && (err == nil || strings.Contains(script, "node-gyp")) {
		out = append(out, "--build-tools")
	}
	if !perms.ExecDeps && slices.ContainsFunc(allow.DepDirs(allow.OS{}, l), holdsProgram) {
		out = append(out, "--exec-deps")
	}
	return out
}

// holdsProgram: dir has an executable binary in it, outside any nested
// node_modules.
func holdsProgram(dir string) bool {
	found, left := false, 5000
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		left--
		switch {
		case err != nil || left < 0:
			return filepath.SkipAll
		case d.IsDir() && d.Name() == "node_modules":
			return filepath.SkipDir
		case d.Type().IsRegular() && !strings.HasSuffix(p, ".node") && !strings.Contains(d.Name(), ".so") &&
			(allow.OS{}).IsExecutableFile(p) && isELF(p):
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found
}

func isELF(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	magic := make([]byte, 4)
	_, err = io.ReadFull(f, magic)
	return err == nil && string(magic) == "\x7fELF"
}

// refusals reads the watcher's report: the programs refused, and everything
// refused as phrases for the report.
func refusals(report io.Reader, project string) (programs, all []string) {
	short := func(p string) string {
		if rest, ok := strings.CutPrefix(p, sandbox.InsideHome+"/"); ok {
			return "~/" + rest
		}
		if rest, ok := strings.CutPrefix(p, project+"/"); ok {
			return "your project's " + rest
		}
		return p
	}
	dec := json.NewDecoder(report)
	for {
		var e watch.Event
		if dec.Decode(&e) != nil {
			return programs, all
		}
		switch e.Kind {
		case watch.Exec:
			programs = append(programs, e.What)
			all = append(all, "run "+short(e.What))
		case watch.Write:
			all = append(all, "write to "+short(e.What))
		case watch.Left:
			if len(e.What) > 80 {
				e.What = e.What[:80] + "…"
			}
			all = append(all, "keep running after its script ended ("+e.What+")")
		}
	}
}
