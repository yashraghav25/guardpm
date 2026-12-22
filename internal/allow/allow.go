// Package allow builds a script's Landlock rules from its package's
// permissions (spec D7, milestone M17): which programs may run, and where it
// may write.
//
// Landlock rules attach to files, not names, so every program is resolved
// to its real path at run time (/bin/sh → /usr/bin/dash, cc →
// /etc/alternatives/cc → /usr/bin/x86_64-linux-gnu-gcc-13), and each
// binary's ELF loader is allowed with it: without its loader no
// dynamically linked program, node included, can start (M2 T1).
package allow

import (
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
)

// Default programs every script may run (spec D7). Each one can only do
// what a script could already do with node, which is always allowed: read
// and write files the sandbox lets it, compute, and run other programs on
// this same list. None reaches the network, interprets another language, or
// is setuid. Programs that aren't installed are simply left out.
var Default = []string{
	// The original D7 list.
	"node", "sh", "cat", "cp", "mv", "rm", "mkdir", "ln", "chmod", "ls",
	"echo", "test", "sed", "grep", "tar", "gzip", "uname", "env", "which",
	// Added in M17b: everyday tools that install scripts use.
	// Files and paths:
	"touch", "basename", "dirname", "readlink", "realpath", "mktemp", "stat", "find", "pwd",
	// Text:
	"head", "tail", "cut", "tr", "sort", "uniq", "wc", "tee", "printf", "expr", "seq",
	// Control flow (xargs and find run only programs on this same list):
	"true", "false", "sleep", "xargs", "[",
	// Verifying and unpacking downloads (gunzip and zcat are sh scripts
	// around gzip):
	"sha256sum", "sha512sum", "sha1sum", "md5sum", "gunzip", "zcat", "xz", "unxz", "bzip2", "unzip",
	// Facts about the machine:
	"date", "id", "nproc",
}

// Never are programs no grant should ever let an install script run, with
// why (spec D7). The default list is checked against this in tests, and the
// per-package program grant (M17c) refuses them.
var Never = map[string]string{
	"curl": "network", "wget": "network", "nc": "network", "ncat": "network", "netcat": "network",
	"socat": "network", "ssh": "network", "scp": "network", "sftp": "network", "rsync": "network",
	"ftp": "network", "telnet": "network", "git": "network, and it runs hooks",
	"bash": "another shell (bash can open network connections through /dev/tcp)",
	"zsh":  "another shell", "ksh": "another shell", "fish": "another shell", "csh": "another shell", "tcsh": "another shell",
	"python": "another interpreter", "python3": "another interpreter (only through --build-tools, for gyp)",
	"perl": "another interpreter", "ruby": "another interpreter", "php": "another interpreter", "lua": "another interpreter",
	"awk": "another interpreter (gawk can open network connections through /inet)", "gawk": "another interpreter with network access (/inet)",
	"mawk": "another interpreter", "busybox": "contains every tool, network ones included",
	"sudo": "privileges", "su": "privileges", "doas": "privileges", "pkexec": "privileges", "newgrp": "privileges",
	"npm": "needs no grant: it's a node script, so it runs already", "npx": "downloads and runs packages", "yarn": "installs packages", "pnpm": "installs packages",
}

// required programs: without them no script can run at all, so failing to
// find one is an error rather than a smaller allowlist.
var required = []string{"node", "sh"}

// BuildTools are what `--build-tools` adds (spec D7): compilers, the
// assembler and linker, make, python3 (for gyp), ar and pkg-config. (make
// also runs touch and printf, which are on the default list since M17b.)
var BuildTools = []string{
	"gcc", "g++", "cc", "c++", "ld", "as", "make", "python3", "ar", "pkg-config",
}

// compilerDirs hold the programs gcc runs itself (cc1, cc1plus, collect2,
// lto-wrapper): Debian/Ubuntu use /usr/libexec/gcc, others /usr/lib/gcc.
var compilerDirs = []string{"/usr/libexec/gcc", "/usr/lib/gcc"}

// systemDirs are where programs are looked up: node's folder, then the
// system's. Never the script's PATH: a package can put a "cat" of its own
// into node_modules/.bin, and allowing that would allow the package's code.
func systemDirs(nodeDir string) []string {
	return []string{nodeDir, "/usr/local/bin", "/usr/bin", "/bin"}
}

// FS is the filesystem as resolution needs it.
type FS interface {
	// Realpath resolves every symlink; an error if p doesn't exist.
	Realpath(p string) (string, error)
	// IsExecutableFile: p is a regular file with an execute bit, neither
	// setuid nor setgid.
	IsExecutableFile(p string) bool
	// IsDir: p is a directory.
	IsDir(p string) bool
	// IsSetID: p exists and is setuid or setgid.
	IsSetID(p string) bool
	// Interpreter is an ELF binary's program interpreter (PT_INTERP), ""
	// for static binaries and non-ELF files (scripts: their #! interpreter
	// is a program on the list in its own right).
	Interpreter(p string) (string, error)
	// Shebang is a script's #! line without the #!, "" for any other file.
	Shebang(p string) string
	List(dir string) []string
}

// Grants are the permissions that change the rules (policy.Permissions).
type Grants struct {
	BuildTools   bool
	ExecOwnFiles bool
	ExecDeps     bool
	Programs     []string // by name (M17c); checked by policy.ValidProgram when the policy was loaded
}

// Layout is where things are for one script.
type Layout struct {
	NodeDir    string // folder holding node
	ProjectDir string
	PackageDir string // the package's own folder: writable, and executable with ExecOwnFiles
	// BinDirs are the node_modules/.bin folders on the script's PATH.
	BinDirs []string
	DepDirs []string
	// RunningDirs are the folders of every package whose scripts run in this
	// install. Each is writable by its own script, so what's in it isn't
	// what the lockfile pinned, and it's never executable for another one.
	RunningDirs []string
}

// Rules is a script's Landlock allowlist.
type Rules struct {
	Exec  []string // real paths of files, or directories (everything beneath)
	Write []string
	// Missing are granted programs that aren't installed on this machine:
	// reported, not fatal (the grant may be for another machine's tools).
	Missing []string
}

// For builds the rules for one script.
func For(fsys FS, g Grants, l Layout) (Rules, error) {
	var r Rules
	add := func(p string) {
		if !slices.Contains(r.Exec, p) {
			r.Exec = append(r.Exec, p)
		}
	}
	for _, name := range Default {
		p, ok := find(fsys, name, l.NodeDir)
		if !ok {
			if slices.Contains(required, name) {
				return Rules{}, fmt.Errorf("allow: can't find %s in %s", name, strings.Join(systemDirs(l.NodeDir), ":"))
			}
			continue
		}
		add(p)
	}
	if g.BuildTools {
		for _, p := range buildTools(fsys, l) {
			add(p)
		}
	}
	if g.ExecOwnFiles {
		add(l.PackageDir)
	}
	if g.ExecDeps {
		for _, d := range DepDirs(fsys, l) {
			add(d)
		}
	}
	for _, name := range g.Programs {
		p, err := CheckProgram(fsys, l.NodeDir, name)
		switch {
		case errors.Is(err, ErrNotInstalled):
			r.Missing = append(r.Missing, name)
		case err != nil:
			return Rules{}, fmt.Errorf("allow: the grant for %w", err) // fail closed: the script doesn't run
		default:
			add(p)
		}
	}
	// Each binary's loader, resolved. (Directories are left out: their
	// binaries, such as gcc's cc1, use the same system loader as the
	// compiler driver that's on the list with them.)
	for _, p := range slices.Clone(r.Exec) {
		if fsys.IsDir(p) {
			continue
		}
		interp, err := fsys.Interpreter(p)
		if err != nil {
			return Rules{}, fmt.Errorf("allow: reading %s: %w", p, err)
		}
		if interp == "" {
			continue
		}
		real, err := fsys.Realpath(interp)
		if err != nil {
			return Rules{}, fmt.Errorf("allow: %s's loader %s: %w", p, interp, err)
		}
		add(real)
	}
	for _, p := range scriptCommands(fsys, l) {
		add(p)
	}
	r.Write = []string{l.PackageDir, "/tmp", "/dev/null"}
	return r, nil
}

// scriptCommands are npm (for `npm run build`) and the commands in
// node_modules/.bin that are node or sh scripts (node-gyp-build,
// prebuild-install, ...). They need no grant: `node <file>` and `sh <file>`
// run the same code, and are always allowed.
func scriptCommands(fsys FS, l Layout) []string {
	var out []string
	if npm, err := fsys.Realpath(filepath.Join(l.NodeDir, "npm")); err == nil && fsys.IsExecutableFile(npm) && fsys.Shebang(npm) == "/usr/bin/env node" {
		out = append(out, npm)
	}
	for _, dir := range l.BinDirs {
		for _, name := range fsys.List(dir) {
			real, err := fsys.Realpath(filepath.Join(dir, name))
			if err != nil || !under(real, filepath.Join(l.ProjectDir, "node_modules")) || ownedByRunning(real, l) || !fsys.IsExecutableFile(real) {
				continue
			}
			switch strings.Join(strings.Fields(fsys.Shebang(real)), " ") {
			case "/usr/bin/env node", "/usr/bin/env sh", "/bin/sh", "/usr/bin/sh":
				out = append(out, real)
			}
		}
	}
	return out
}

// DepDirs are the dependencies' folders --exec-deps makes executable. A
// Landlock rule covers everything beneath a folder, so a dependency with a
// running package nested inside it is left out too.
func DepDirs(fsys FS, l Layout) []string {
	var out []string
	for _, dir := range l.DepDirs {
		real, err := fsys.Realpath(dir)
		if err != nil || !fsys.IsDir(real) ||
			slices.ContainsFunc(l.RunningDirs, func(r string) bool { return under(r, real) }) {
			continue
		}
		out = append(out, real)
	}
	return out
}

// ownedByRunning: p is part of a package whose scripts run in this install,
// and not of one nested in its node_modules (a package of its own, which its
// script can't write).
func ownedByRunning(p string, l Layout) bool {
	for _, r := range l.RunningDirs {
		if under(p, r) && !strings.Contains(strings.TrimPrefix(p, r)+"/", "/node_modules/") {
			return true
		}
	}
	return false
}

func under(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, dir+"/")
}

// buildTools resolves the --build-tools programs: the toolchain, gcc's own
// helper programs, and npm's node-gyp launcher (npm runs the implicit
// `node-gyp rebuild` through it, M1) plus node-gyp itself, both npm's copy
// and any in the project's node_modules/.bin.
func buildTools(fsys FS, l Layout) []string {
	var out []string
	for _, name := range BuildTools {
		if p, ok := find(fsys, name, l.NodeDir); ok {
			out = append(out, p)
		}
	}
	for _, d := range compilerDirs {
		if real, err := fsys.Realpath(d); err == nil && fsys.IsDir(real) {
			out = append(out, real)
		}
	}
	if npm, ok := npmRoot(fsys, l.NodeDir); ok {
		for _, d := range []string{
			filepath.Join(npm, "node_modules/@npmcli/run-script/lib/node-gyp-bin"),
			filepath.Join(npm, "node_modules/node-gyp/bin"),
			filepath.Join(npm, "node_modules/node-gyp/gyp"), // make runs it to regenerate a Makefile
		} {
			if real, err := fsys.Realpath(d); err == nil && fsys.IsDir(real) {
				out = append(out, real)
			}
		}
	}
	if real, err := fsys.Realpath(filepath.Join(l.ProjectDir, "node_modules/.bin/node-gyp")); err == nil && fsys.IsExecutableFile(real) {
		out = append(out, real)
	}
	return out
}

// find looks name up in the system folders and resolves it.
func find(fsys FS, name, nodeDir string) (string, bool) {
	for _, dir := range systemDirs(nodeDir) {
		real, err := fsys.Realpath(filepath.Join(dir, name))
		if err == nil && fsys.IsExecutableFile(real) {
			return real, true
		}
	}
	return "", false
}

// npmRoot is npm's own folder: node's folder holds an `npm` link to
// <root>/bin/npm-cli.js.
func npmRoot(fsys FS, nodeDir string) (string, bool) {
	real, err := fsys.Realpath(filepath.Join(nodeDir, "npm"))
	if err != nil || filepath.Base(filepath.Dir(real)) != "bin" {
		return "", false
	}
	return filepath.Dir(filepath.Dir(real)), true
}

// Covers reports whether exec allows running p (a real path).
func (r Rules) Covers(p string) bool {
	for _, e := range r.Exec {
		if p == e || strings.HasPrefix(p, e+"/") {
			return true
		}
	}
	return false
}

// ErrNotInstalled: a granted program isn't on this machine.
var ErrNotInstalled = errors.New("not installed")

// CheckProgram resolves a granted program's name (M17c) the way the default
// list is resolved: node's folder and the system folders only, the real file.
// It refuses the file itself, whatever it's called, when it is setuid or
// setgid, or the same file as a program that can never be granted or a build
// tool (nc → nc.openbsd, python3.12 → python3). The name's own rules are
// policy.ValidProgram's; a path or a never-allowed name is refused here too,
// in case a plan was built from anything else.
func CheckProgram(fsys FS, nodeDir, name string) (string, error) {
	if strings.Contains(name, "/") || name == "" || name == "." || name == ".." {
		return "", fmt.Errorf("%q: not a program name", name)
	}
	if why, ok := Never[name]; ok {
		return "", fmt.Errorf("%s: can't be granted (%s)", name, why)
	}
	for _, dir := range systemDirs(nodeDir) {
		real, err := fsys.Realpath(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		if fsys.IsSetID(real) {
			return "", fmt.Errorf("%s: %s is setuid or setgid, so it can't be granted", name, real)
		}
		if !fsys.IsExecutableFile(real) {
			continue
		}
		if other := forbiddenAs(fsys, nodeDir, real); other != "" {
			return "", fmt.Errorf("%s: %s is %s, which can't be granted", name, real, other)
		}
		return real, nil
	}
	return "", fmt.Errorf("%s: %w in %s", name, ErrNotInstalled, strings.Join(systemDirs(nodeDir), ":"))
}

// forbiddenAs says which never-allowed program or build tool real is, or "".
func forbiddenAs(fsys FS, nodeDir, real string) string {
	names := slices.Sorted(maps.Keys(Never))
	for _, name := range append(names, BuildTools...) {
		for _, dir := range systemDirs(nodeDir) {
			if p, err := fsys.Realpath(filepath.Join(dir, name)); err == nil && p == real {
				return name
			}
		}
	}
	for _, d := range compilerDirs {
		if dir, err := fsys.Realpath(d); err == nil && strings.HasPrefix(real, dir+"/") {
			return "part of the compiler"
		}
	}
	return ""
}

// Kind says which grant would allow running p, for the report.
type Kind int

const (
	Other     Kind = iota // nothing guardpm offers: only the default programs run
	OwnFile               // in the package's own folder: --exec-own
	DepFile               // in a dependency's folder: --exec-deps
	BuildTool             // a compiler or build tool: --build-tools
	Program               // a system program: --allow-program <name>
	Forbidden             // a program no grant allows (allow.Never, or setuid)
)

// Classify says which grant would allow running p (a real path) and, for a
// grantable system program, the name to grant it by.
func Classify(fsys FS, l Layout, p string) (Kind, string) {
	if p == l.PackageDir || strings.HasPrefix(p, l.PackageDir+"/") {
		return OwnFile, ""
	}
	if (Rules{Exec: buildTools(fsys, l)}).Covers(p) {
		return BuildTool, ""
	}
	if (Rules{Exec: DepDirs(fsys, l)}).Covers(p) {
		return DepFile, ""
	}
	if fsys.IsSetID(p) || forbiddenAs(fsys, l.NodeDir, p) != "" {
		return Forbidden, ""
	}
	name := filepath.Base(p)
	if real, err := CheckProgram(fsys, l.NodeDir, name); err == nil && real == p {
		return Program, name
	} else if err != nil && !errors.Is(err, ErrNotInstalled) {
		return Forbidden, ""
	}
	return Other, ""
}
