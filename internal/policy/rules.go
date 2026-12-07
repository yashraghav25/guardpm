package policy

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// ValidHost checks a network grant (spec D8): a plain lowercase hostname. No
// scheme, port, path, wildcard or trailing dot, so the proxy's exact-match
// allowlist means exactly what the reviewer reads.
func ValidHost(h string) error {
	switch {
	case h == "":
		return errors.New("empty hostname")
	case strings.Contains(h, "://"):
		return fmt.Errorf("%q is a URL; give just the hostname", h)
	case strings.ContainsAny(h, "*?"):
		return fmt.Errorf("%q has a wildcard; list each host exactly (spec D8)", h)
	case strings.ContainsAny(h, ":/[]"):
		return fmt.Errorf("%q has a port, path or address brackets; give just the hostname", h)
	case h != strings.ToLower(h):
		return fmt.Errorf("%q must be lowercase (%q)", h, strings.ToLower(h))
	case strings.HasSuffix(h, "."):
		return fmt.Errorf("%q has a trailing dot", h)
	case len(h) > 253:
		return fmt.Errorf("%q is longer than 253 characters", h)
	}
	for _, label := range strings.Split(h, ".") {
		if !hostLabel.MatchString(label) {
			return fmt.Errorf("%q isn't a valid hostname (bad part %q)", h, label)
		}
	}
	return nil
}

var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Reserved environment variables can't be granted: guardpm sets them itself
// inside every sandbox (spec D9), several are decoys whose real values must
// never reach a script, and npm_* variables are npm's own (and npm config
// such as npm_config__authToken can hold credentials).
var reservedEnv = []string{
	"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
	"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
	"GITHUB_TOKEN", "NPM_TOKEN", "NODE_AUTH_TOKEN",
}

var reservedEnvPrefixes = []string{"NPM_", "GUARDPM_", "LD_"}

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ValidEnvName checks an environment-variable grant (spec D9).
func ValidEnvName(name string) error {
	if !envName.MatchString(name) {
		return fmt.Errorf("%q isn't a valid environment variable name", name)
	}
	upper := strings.ToUpper(name)
	for _, r := range reservedEnv {
		if upper == r {
			return fmt.Errorf("%s can't be granted: guardpm sets it itself in every sandbox (spec D9)", name)
		}
	}
	for _, prefix := range reservedEnvPrefixes {
		if strings.HasPrefix(upper, prefix) {
			return fmt.Errorf("%s can't be granted: %s* variables are reserved (npm's own config, guardpm's, or the dynamic linker's)", name, prefix)
		}
	}
	return nil
}

var (
	plainName  = regexp.MustCompile(`^[a-z0-9][a-z0-9._~-]*$`)
	scopedName = regexp.MustCompile(`^@[a-z0-9][a-z0-9._~-]*/[a-z0-9][a-z0-9._~-]*$`)
	legacyName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]*$`) // old packages may have capitals
)

// ValidPackageName checks an npm package name (plain or scoped).
func ValidPackageName(name string) error {
	if len(name) == 0 || len(name) > 214 {
		return fmt.Errorf("%q isn't a valid npm package name (length)", name)
	}
	if strings.HasPrefix(name, "@") {
		if !scopedName.MatchString(name) {
			return fmt.Errorf("%q isn't a valid scoped npm package name", name)
		}
		return nil
	}
	if !plainName.MatchString(name) && !legacyName.MatchString(name) {
		return fmt.Errorf("%q isn't a valid npm package name", name)
	}
	return nil
}

// validIntegrity checks a lockfile integrity value: one or more
// space-separated "<algorithm>-<base64>" hashes (Subresource Integrity).
func validIntegrity(s string) error {
	if s == "" {
		return errors.New("is empty (copy it from the lockfile)")
	}
	for _, h := range strings.Fields(s) {
		alg, digest, ok := strings.Cut(h, "-")
		if !ok || digest == "" || !(alg == "sha512" || alg == "sha384" || alg == "sha256" || alg == "sha1") {
			return fmt.Errorf("%q isn't a lockfile integrity value (expected e.g. sha512-…)", s)
		}
		if !base64ish.MatchString(digest) {
			return fmt.Errorf("%q has a malformed hash", s)
		}
	}
	return nil
}

var base64ish = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
