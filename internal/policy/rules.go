package policy

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/yashraghav25/guardpm/internal/allow"
)

var programName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)

// refusedFamilies catches shells, interpreters, compilers and network tools
// under any version, variant or target (python3.12, perl5.38, gcc-13,
// x86_64-linux-gnu-gcc-13, ld.bfd, nc.openbsd, nc.traditional), which an
// exact-name list would miss.
var refusedFamilies = regexp.MustCompile(`^(?:[a-z0-9_]+-)*(?:` +
	`python|perl|ruby|php|lua|luajit|tclsh|wish|expect|java|jshell|deno|bun|nodejs|pwsh|` +
	`awk|gawk|mawk|nawk|bash|zsh|ksh|mksh|csh|tcsh|fish|busybox|toybox|` +
	`gcc|g\+\+|cc|c\+\+|clang|clang\+\+|cpp|ld|as|ccache|distcc|` +
	`curl|wget|nc|ncat|netcat|socat|ssh|scp|sftp|rsync|ftp|telnet` +
	`)(?:[0-9][0-9.]*)?(?:[-.][a-z0-9][a-z0-9.+]*)*$`)

// ValidProgram checks a program grant (spec D7, M17c) by name alone, wherever
// it comes from: `guardpm approve --allow-program` and the policy file
// itself, so a hand edit meets the same refusals. A grant is a plain program
// name, looked up in the system folders at run time; it can never name a
// network tool, another shell or interpreter, a compiler (those come only
// with --build-tools) or a privilege tool. (At run time the name is also
// resolved and refused if it's the same file as one of those, or setuid:
// see allow.For.)
func ValidProgram(name string) error {
	switch {
	case strings.Contains(name, "/"):
		return fmt.Errorf("%q is a path; give a program's name (it's looked up in the system folders)", name)
	case !programName.MatchString(name):
		return fmt.Errorf("%q isn't a program name", name)
	}
	if why, ok := allow.Never[name]; ok {
		return fmt.Errorf("%s can't be granted to an install script: %s", name, why)
	}
	if slices.Contains(allow.BuildTools, name) {
		return fmt.Errorf("%s is a build tool: grant --build-tools instead", name)
	}
	if refusedFamilies.MatchString(strings.ToLower(name)) {
		return fmt.Errorf("%s looks like a shell, interpreter, compiler or network tool, which can't be granted to an install script", name)
	}
	return nil
}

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
	// The proxy never matches an address, nor a name some resolvers read as
	// one (a last label that's a number: 2130706433, 10.0.0.1, 0x7f.1), so
	// such a grant could never work (spec D8, M18).
	last := h[strings.LastIndex(h, ".")+1:]
	if strings.HasPrefix(last, "0x") || strings.Trim(last, "0123456789") == "" {
		return fmt.Errorf("%q is (or looks like) an IP address; grant the hostname the package uses", h)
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
	// Set by the sandbox for the proxy (M19).
	"NODE_USE_ENV_PROXY",
	// Every grant also reaches npm in the outer sandbox (the union, D9), so
	// this would change how npm itself runs, not just one package (M20).
	"NODE_OPTIONS",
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
