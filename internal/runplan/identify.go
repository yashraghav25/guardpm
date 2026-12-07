package runplan

import (
	"fmt"
	"path/filepath"
	"strings"
)

// Action is what the shim does with one call from npm (spec D7 table).
type Action int

const (
	Refuse     Action = iota // can't be identified, or npm's view disagrees: the install fails
	DeferRoot                // the project's own script: runs after the dependencies (M24)
	SkipDenied               // denied by the project's allowScripts (D16)
	Run                      // run it in this package's inner sandbox
)

// Identified is the shim's verdict for one call.
type Identified struct {
	Action  Action
	Package Package
	Reason  string // for Refuse
}

// Identify decides what to do with a script npm asked the shim to run, from
// the working directory npm gave it and npm's own environment. Package code
// controls neither: npm sets both before any of the package's code runs.
//
// The identity is the install path (working directory → inventory). npm's
// npm_package_name, npm_package_version and npm_package_integrity must then
// agree with the lockfile entry at that path; any disagreement refuses,
// because a wrong identity would mean wrong permissions (M13 review focus).
func (p *Plan) Identify(wd string, getenv func(string) string) Identified {
	refuse := func(format string, a ...any) Identified {
		return Identified{Action: Refuse, Reason: fmt.Sprintf(format, a...)}
	}
	wd = filepath.Clean(wd)
	if wd == p.ProjectDir {
		return Identified{Action: DeferRoot}
	}
	rel, err := filepath.Rel(p.ProjectDir, wd)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return refuse("%s is outside the project", wd)
	}
	pkg, ok := p.Lookup(filepath.ToSlash(rel))
	if !ok {
		return refuse("%s isn't a package with install scripts in the lockfile inventory", rel)
	}
	for _, c := range []struct{ env, want string }{
		{"npm_package_name", pkg.Name},
		{"npm_package_version", pkg.Version},
	} {
		if got := getenv(c.env); got != c.want {
			return refuse("npm says %s=%q, but the lockfile has %q at %s", c.env, got, c.want, rel)
		}
	}
	got := getenv("npm_package_integrity")
	switch {
	case pkg.Integrity == "" && (got == "" || got == "null"):
		// No integrity on either side (npm passes the string "null").
	case got != pkg.Integrity:
		return refuse("npm says npm_package_integrity=%q, but the lockfile has %q at %s", got, pkg.Integrity, rel)
	}
	if pkg.DeniedByNPM {
		return Identified{Action: SkipDenied, Package: pkg}
	}
	return Identified{Action: Run, Package: pkg}
}
