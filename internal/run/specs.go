package run

import (
	"fmt"
	"regexp"
	"strings"
)

// CheckSpec accepts a package spec for `guardpm install` (milestone M26)
// only if it's one guardpm handles, before npm changes anything (spec D14):
// a registry package (name, name@version, @scope/name@range, an npm:
// alias) or a local tarball. It refuses git dependencies (including GitHub
// shorthand like user/repo), remote URLs, local folders and link: specs,
// and anything that looks like an option.
func CheckSpec(spec string) error {
	switch {
	case spec == "":
		return fmt.Errorf("an empty package name")
	case strings.HasPrefix(spec, "-"):
		return fmt.Errorf("%q looks like an option, not a package: guardpm passes nothing but package names to npm", spec)
	case strings.ContainsAny(spec, "\x00\n\r"):
		return fmt.Errorf("%q isn't a package name", spec)
	}
	// name@what: what can be a version, a range, a tag, or any of the
	// sources below.
	name, what, named := splitSpec(spec)
	named = named && packageName.MatchString(name)
	if !named {
		if why := outOfScope(spec); why != "" {
			return fmt.Errorf("%q is %s; guardpm adds registry packages and local tarballs only (spec D14)", spec, why)
		}
		if isLocal(spec) {
			return nil // a local tarball (outOfScope refuses folders)
		}
	}
	if named {
		if strings.HasPrefix(what, "npm:") {
			return CheckSpec(strings.TrimPrefix(what, "npm:")) // an alias: what it points at
		}
		if why := outOfScope(what); why != "" {
			return fmt.Errorf("%q is %s; guardpm adds registry packages and local tarballs only (spec D14)", spec, why)
		}
		if isLocal(what) {
			return nil // a local tarball, named
		}
		if strings.Contains(what, "/") {
			return fmt.Errorf("%q: %q isn't a version, a range or a tag", spec, what)
		}
		return nil
	}
	if !packageName.MatchString(spec) {
		return fmt.Errorf("%q isn't a package name", spec)
	}
	return nil
}

// packageName is an npm package name, scoped or not (lowercase in new
// packages, but old ones have capitals).
var packageName = regexp.MustCompile(`^(@[A-Za-z0-9][A-Za-z0-9._~-]*/)?[A-Za-z0-9][A-Za-z0-9._~-]*$`)

// splitSpec splits name@what; ok is false for a bare name.
func splitSpec(spec string) (name, what string, ok bool) {
	from := 0
	if strings.HasPrefix(spec, "@") {
		from = 1 // a scope's own @
	}
	i := strings.Index(spec[from:], "@")
	if i < 0 {
		return "", "", false
	}
	i += from
	return spec[:i], spec[i+1:], true
}

// outOfScope says why npm wouldn't fetch s from the registry or a local
// tarball, or "" if it would (or s is a name, version, range or tag).
func outOfScope(s string) string {
	lower := strings.ToLower(s)
	for _, p := range []string{"git+", "git:", "github:", "gitlab:", "bitbucket:", "gist:", "ssh:"} {
		if strings.HasPrefix(lower, p) {
			return "a git dependency"
		}
	}
	switch {
	case strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://"):
		return "a remote URL"
	case strings.Contains(lower, "://"):
		return "a URL"
	case strings.HasPrefix(lower, "link:"):
		return "a link to a local folder"
	}
	if isLocal(s) {
		for _, ext := range []string{".tgz", ".tar.gz", ".tar"} {
			if strings.HasSuffix(lower, ext) {
				return "" // a local tarball: fine (D4)
			}
		}
		return "a local folder"
	}
	// npm reads user/repo (no scope) as a GitHub repository.
	if !strings.HasPrefix(s, "@") && strings.Contains(s, "/") && !strings.Contains(s, "@") {
		return "a GitHub repository (npm reads user/repo as one)"
	}
	return ""
}

// isLocal: npm reads s as a local path (a file: spec or a path).
func isLocal(s string) bool {
	return strings.HasPrefix(strings.ToLower(s), "file:") || strings.HasPrefix(s, ".") || strings.HasPrefix(s, "/") ||
		strings.HasPrefix(s, "~") || windowsPath.MatchString(s)
}

var windowsPath = regexp.MustCompile(`^[A-Za-z]:[\\/]`)
