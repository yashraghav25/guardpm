// Package lockfile reads a project's npm lockfile into guardpm's inventory of
// packages that have install scripts (spec D4), applies npm's allowScripts
// denials (D16), and refuses projects outside the MVP's scope (D14).
//
// It reads through an fs.FS rooted at the project folder and never runs
// anything, so it can be tested with in-memory file systems.
package lockfile

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Lifecycle events npm runs for an installed dependency (spec D3).
var dependencyEvents = []string{"preinstall", "install", "postinstall"}

// Lifecycle events npm ci runs for the project itself, in order. guardpm runs
// these unsandboxed after all dependencies succeed (spec D3, phase 5).
var rootEvents = []string{"preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare"}

// Package is one installed package from the lockfile.
type Package struct {
	Path      string // install path, e.g. "node_modules/a/node_modules/b"
	Name      string
	Version   string
	Integrity string
	Resolved  string
	Optional  bool // npm may skip it if its install fails (spec D17)

	// Scripted means npm will run at least one install-time script for it.
	Scripted bool
	// Reason explains Scripted: "lockfile" (hasInstallScript) or "binding.gyp"
	// (npm's implicit node-gyp rebuild, which the lockfile doesn't record; M1).
	Reason string
	// Events are the install-time scripts npm will run, in order, when known
	// (they need the installed package.json). The implicit node-gyp step is
	// reported as "install (node-gyp rebuild)".
	Events []string
	// DeniedByNPM: the project's allowScripts sets this name to false, so
	// guardpm skips its scripts entirely (spec D16).
	DeniedByNPM bool
	// Stale: node_modules has a different version (or nothing) at Path.
	Stale bool
	// Dependencies are the names in its dependencies and
	// optionalDependencies, sorted.
	Dependencies []string
}

// Inventory is everything guardpm needs to know from the lockfile.
type Inventory struct {
	LockfileName    string // "package-lock.json" or "npm-shrinkwrap.json"
	LockfileVersion int
	Packages        []Package // every installed package, sorted by path
	RootScripts     []string  // the project's own lifecycle scripts, in npm ci order
	// Installed means node_modules exists, so installed package.json files
	// were read and the binding.gyp rule was applied (spec D4).
	Installed bool
}

// Scripted returns the packages npm will run install scripts for, including
// those denied by allowScripts (check DeniedByNPM).
func (inv Inventory) Scripted() []Package {
	var out []Package
	for _, p := range inv.Packages {
		if p.Scripted {
			out = append(out, p)
		}
	}
	return out
}

// DependencyPaths are the install paths of p's own dependencies, found the
// way node looks them up: p's node_modules, then each one above it. One that
// isn't in the lockfile is left out.
func (inv Inventory) DependencyPaths(p Package) []string {
	installed := map[string]bool{}
	for _, q := range inv.Packages {
		installed[q.Path] = true
	}
	var out []string
	for _, name := range p.Dependencies {
		for from := p.Path; ; {
			at := path.Join(from, "node_modules", name)
			if installed[at] {
				out = append(out, at)
				break
			}
			if from == "" {
				break
			}
			i := strings.LastIndex(from, "node_modules/")
			from = strings.TrimSuffix(from[:max(i, 0)], "/")
		}
	}
	return out
}

// StaleCount is how many packages in node_modules don't match the lockfile.
func (inv Inventory) StaleCount() int {
	n := 0
	for _, p := range inv.Packages {
		if p.Stale {
			n++
		}
	}
	return n
}

// ScopeError lists every reason a project is outside guardpm's scope
// (spec D14). The CLI maps it to exit code 2.
type ScopeError struct {
	Problems []string
}

func (e *ScopeError) Error() string {
	return "this project is outside what guardpm supports:\n  - " + strings.Join(e.Problems, "\n  - ")
}

type rawLock struct {
	LockfileVersion int                 `json:"lockfileVersion"`
	Packages        map[string]rawEntry `json:"packages"`
}

type rawEntry struct {
	Name             string          `json:"name"`
	Version          string          `json:"version"`
	Resolved         string          `json:"resolved"`
	Integrity        string          `json:"integrity"`
	Link             bool            `json:"link"`
	Optional         bool            `json:"optional"`
	DevOptional      bool            `json:"devOptional"`
	HasInstallScript bool            `json:"hasInstallScript"`
	Workspaces       json.RawMessage `json:"workspaces"`

	Dependencies         map[string]string `json:"dependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
}

type rawManifest struct {
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Scripts      map[string]string `json:"scripts"`
	Workspaces   json.RawMessage   `json:"workspaces"`
	AllowScripts json.RawMessage   `json:"allowScripts"`

	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
}

// Load reads the project rooted at fsys.
func Load(fsys fs.FS) (Inventory, error) {
	var inv Inventory
	var problems []string

	rootData, err := fs.ReadFile(fsys, "package.json")
	if err != nil {
		return inv, &ScopeError{Problems: []string{"no package.json in this folder: run guardpm from your project's root"}}
	}
	var root rawManifest
	if err := json.Unmarshal(rootData, &root); err != nil {
		return inv, &ScopeError{Problems: []string{"package.json isn't valid JSON: " + err.Error()}}
	}

	// npm uses npm-shrinkwrap.json instead of package-lock.json when both exist.
	var lockData []byte
	for _, name := range []string{"npm-shrinkwrap.json", "package-lock.json"} {
		if data, err := fs.ReadFile(fsys, name); err == nil {
			inv.LockfileName, lockData = name, data
			break
		}
	}
	if lockData == nil {
		return inv, &ScopeError{Problems: []string{
			"no package-lock.json: create one without running any package code, with `npm install --package-lock-only --ignore-scripts`"}}
	}
	var lock rawLock
	if err := json.Unmarshal(lockData, &lock); err != nil {
		return inv, &ScopeError{Problems: []string{inv.LockfileName + " isn't valid JSON: " + err.Error()}}
	}
	inv.LockfileVersion = lock.LockfileVersion
	switch {
	case lock.LockfileVersion < 2 || lock.Packages == nil:
		return inv, &ScopeError{Problems: []string{fmt.Sprintf(
			"%s is lockfile version %d; guardpm needs version 2 or newer (npm 7+). Upgrade it with `npm install --package-lock-only --ignore-scripts` (spec D4)",
			inv.LockfileName, lock.LockfileVersion)}}
	case lock.LockfileVersion > 3:
		return inv, &ScopeError{Problems: []string{fmt.Sprintf(
			"%s is lockfile version %d, newer than guardpm understands (2 and 3)", inv.LockfileName, lock.LockfileVersion)}}
	}

	if len(root.Workspaces) > 0 || len(lock.Packages[""].Workspaces) > 0 {
		problems = append(problems, "npm workspaces aren't supported yet (spec D14)")
	}
	problems = append(problems, rootSpecProblems(root)...)

	denied, err := parseDenials(root.AllowScripts)
	if err != nil {
		problems = append(problems, err.Error())
	}

	_, nmErr := fs.Stat(fsys, "node_modules")
	inv.Installed = nmErr == nil

	for p, e := range lock.Packages {
		if p == "" || !isInstallPath(p) {
			continue // the root, or the source folder of a link
		}
		if e.Link {
			problems = append(problems, fmt.Sprintf("%s is a link to the folder %q (a file: folder dependency or workspace); only registry packages and file: tarballs are supported (spec D14)", p, e.Resolved))
			continue
		}
		if isGit(e.Resolved) {
			problems = append(problems, fmt.Sprintf("%s comes from git (%s); git dependencies aren't supported (spec D14)", p, e.Resolved))
			continue
		}
		pkg := Package{
			Path: p, Name: e.Name, Version: e.Version,
			Integrity: e.Integrity, Resolved: e.Resolved,
			Optional: e.Optional || e.DevOptional,
		}
		if pkg.Name == "" {
			pkg.Name = nameFromPath(p)
		}
		for _, deps := range []map[string]string{e.Dependencies, e.OptionalDependencies} {
			for name := range deps {
				if validDependency(name) && !slices.Contains(pkg.Dependencies, name) {
					pkg.Dependencies = append(pkg.Dependencies, name)
				}
			}
		}
		slices.Sort(pkg.Dependencies)
		if e.HasInstallScript {
			pkg.Scripted, pkg.Reason = true, "lockfile"
		}
		if inv.Installed {
			applyInstalled(fsys, &pkg)
		}
		pkg.DeniedByNPM = pkg.Scripted && denied[pkg.Name]
		inv.Packages = append(inv.Packages, pkg)
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return Inventory{}, &ScopeError{Problems: problems}
	}

	sort.Slice(inv.Packages, func(i, j int) bool { return inv.Packages[i].Path < inv.Packages[j].Path })
	for _, ev := range rootEvents {
		if root.Scripts[ev] != "" {
			inv.RootScripts = append(inv.RootScripts, ev)
		}
	}
	// The project's own binding.gyp gets the same implicit build.
	if _, err := fs.Stat(fsys, "binding.gyp"); err == nil && root.Scripts["install"] == "" && root.Scripts["preinstall"] == "" {
		inv.RootScripts = insertInstall(inv.RootScripts)
	}
	return inv, nil
}

// applyInstalled reads the installed package.json and binding.gyp at
// pkg.Path: it fills in Events and applies npm's implicit node-gyp rule
// (spec D4), which the lockfile doesn't record.
func applyInstalled(fsys fs.FS, pkg *Package) {
	data, err := fs.ReadFile(fsys, path.Join(pkg.Path, "package.json"))
	var m rawManifest
	if err != nil || json.Unmarshal(data, &m) != nil || m.Version != pkg.Version {
		pkg.Stale = true
		return
	}
	for _, ev := range dependencyEvents {
		if m.Scripts[ev] != "" {
			pkg.Events = append(pkg.Events, ev)
		}
	}
	// npm: "If there is a binding.gyp file in the root of your package and you
	// haven't defined your own install or preinstall scripts, npm will default
	// the install command to compile using node-gyp."
	if _, err := fs.Stat(fsys, path.Join(pkg.Path, "binding.gyp")); err == nil &&
		m.Scripts["install"] == "" && m.Scripts["preinstall"] == "" {
		pkg.Events = insertInstall(pkg.Events)
		if !pkg.Scripted {
			pkg.Scripted, pkg.Reason = true, "binding.gyp"
		}
	}
}

// ImplicitInstall is npm's implicit install step for a package with a
// binding.gyp and neither an install nor a preinstall script (spec D4).
const ImplicitInstall = "install (node-gyp rebuild)"

// insertInstall puts the implicit install step in npm's order. It only
// exists without a preinstall, so it comes first: before postinstall, and
// before the root's prepublish and prepare scripts (M24 found it was put
// after them).
func insertInstall(events []string) []string {
	return append([]string{ImplicitInstall}, events...)
}

// parseDenials reads allowScripts and returns the package names explicitly
// set to false. Denials apply by name, which is how `npm deny-scripts`
// writes them; a version-qualified false denies every version, which only
// ever runs fewer scripts (spec D16).
func parseDenials(raw json.RawMessage) (map[string]bool, error) {
	denied := map[string]bool{}
	if len(raw) == 0 {
		return denied, nil
	}
	var entries map[string]any
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, errors.New(`package.json "allowScripts" must be an object of package names to true/false; guardpm won't guess which packages you denied (spec D16)`)
	}
	for key, v := range entries {
		if allowed, ok := v.(bool); ok && !allowed {
			denied[specName(key)] = true
		}
	}
	return denied, nil
}

// specName strips a version from an allowScripts key: "a@1.2.3" → "a",
// "@scope/a@^1" → "@scope/a".
func specName(key string) string {
	start := 0
	if strings.HasPrefix(key, "@") {
		start = 1
	}
	if i := strings.Index(key[start:], "@"); i >= 0 {
		return key[:start+i]
	}
	return key
}

func isInstallPath(p string) bool {
	return strings.HasPrefix(p, "node_modules/") || strings.Contains(p, "/node_modules/")
}

func nameFromPath(p string) string {
	i := strings.LastIndex(p, "node_modules/")
	return p[i+len("node_modules/"):]
}

// validDependency: a name that can only be a folder of node_modules, since
// it becomes a path.
func validDependency(name string) bool {
	scope, rest, scoped := strings.Cut(name, "/")
	if !scoped {
		scope, rest = "@", name
	}
	return strings.HasPrefix(scope, "@") && rest != "" && rest != "." && rest != ".." && !strings.Contains(rest, "/")
}

func isGit(resolved string) bool {
	for _, prefix := range []string{"git+", "git://", "git@", "github:", "gitlab:", "bitbucket:", "gist:"} {
		if strings.HasPrefix(resolved, prefix) {
			return true
		}
	}
	return false
}

// githubShorthand matches "owner/repo" or "owner/repo#ref" dependency specs.
var githubShorthand = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(#.*)?$`)

// rootSpecProblems checks the project's own dependency specs. Remote tarball
// URLs are only detectable here: in the lockfile, a transitive remote tarball
// looks like a private-registry package (and npm still checks its integrity).
func rootSpecProblems(root rawManifest) []string {
	var out []string
	for _, deps := range []map[string]string{root.Dependencies, root.DevDependencies, root.OptionalDependencies} {
		for name, spec := range deps {
			switch {
			case strings.HasPrefix(spec, "http://") || strings.HasPrefix(spec, "https://"):
				out = append(out, fmt.Sprintf("%s comes from a remote tarball URL (%s); not supported yet (spec D14)", name, spec))
			case isGit(spec) || (githubShorthand.MatchString(spec) && !strings.HasPrefix(spec, "@")):
				out = append(out, fmt.Sprintf("%s comes from git (%s); git dependencies aren't supported (spec D14)", name, spec))
			case strings.HasPrefix(spec, "link:"):
				out = append(out, fmt.Sprintf("%s is a link: dependency (%s); not supported (spec D14)", name, spec))
			}
		}
	}
	return out
}
