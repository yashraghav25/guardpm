// Package sandbox builds guardpm's bubblewrap sandboxes (spec D6, D7).
//
// Building the bwrap arguments is pure, so the mount list (the review focus:
// anything mounted is visible to malware) is checked by unit tests without
// starting anything. The layout follows the M2 spike, which verified it on
// WSL2 and both GitHub runners; this is a rewrite, not an import.
package sandbox

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Fixed paths inside a sandbox.
const (
	InsideHome = "/home/sandbox"        // the fake HOME (decoys arrive in M21)
	InsideSelf = "/opt/guardpm/guardpm" // this binary, for the __exec helper
)

// Inner describes the sandbox one package's install script runs in (D7).
type Inner struct {
	// NodeModules is the project's node_modules folder (absolute). It's
	// mounted read-only, so a script can load its dependencies.
	NodeModules string
	// PackageDir is the package's own folder (absolute, inside NodeModules):
	// the only folder the script can write besides its private /tmp. The
	// packages nested in its own node_modules stay read-only.
	PackageDir string
	// NodeDir is the folder holding the node binary. It goes first on PATH,
	// and its installation is mounted read-only if it lives outside /usr.
	NodeDir string
	// Self is the host path of the guardpm binary, mounted at InsideSelf.
	Self string
	// Env adds variables to the clean environment (spec D9). It can't
	// override the ones the sandbox sets itself.
	Env map[string]string
	// Path replaces the default PATH: npm builds one for every script, with
	// the node_modules/.bin folders and its node-gyp launcher first (found in
	// M13: npm's implicit `node-gyp rebuild` needs it). Absolute entries
	// only, so an empty entry can't mean "the current folder". Which
	// programs may actually run is Landlock's job (M17).
	Path string
	// Hardening adds --disable-userns (bubblewrap 0.8.0+, spec D18 U2).
	Hardening bool
	// Command is what runs inside, in PackageDir.
	Command []string
}

// sandboxVars are set by the sandbox itself and can't be overridden.
var sandboxVars = []string{"PATH", "HOME", "TMPDIR", "LANG"}

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Args returns the bwrap arguments (not including "bwrap") for the inner
// sandbox. The order matters to bwrap: mounts are applied in sequence, so
// the package's writable bind comes after the read-only node_modules, and the
// root is made read-only last.
func (in Inner) Args() ([]string, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	a := []string{
		// Every namespace, including network: no connections at all (D7, D8).
		"--unshare-all", "--unshare-user",
	}
	if in.Hardening {
		a = append(a, "--disable-userns") // scripts can't build their own sandboxes (M2 T3)
	}
	a = append(a, lifetimeFlags...)
	a = append(a, systemView(in.NodeDir)...)
	nested := filepath.Join(in.PackageDir, "node_modules")
	a = append(a,
		"--ro-bind", in.Self, InsideSelf,
		"--ro-bind", in.NodeModules, in.NodeModules,
		"--bind", in.PackageDir, in.PackageDir, // the ONLY writable host folder...
		// ...except the packages nested inside it: they're other packages,
		// each run in its own sandbox (spec D7). A mount point can't be
		// renamed or removed, so the script can't swap it out either.
		"--ro-bind-try", nested, nested,
		"--dir", InsideHome,
		"--remount-ro", "/", // everything else in the sandbox's own root is read-only too
	)
	for _, kv := range in.environment() {
		a = append(a, "--setenv", kv[0], kv[1])
	}
	a = append(a, "--chdir", in.PackageDir, "--")
	return append(a, in.Command...), nil
}

func (in Inner) environment() [][2]string {
	env := map[string]string{
		"PATH":   in.NodeDir + ":/usr/local/bin:/usr/bin:/bin",
		"HOME":   InsideHome,
		"TMPDIR": "/tmp",
		"LANG":   "C.UTF-8",
	}
	if in.Path != "" {
		env["PATH"] = in.Path
	}
	for k, v := range in.Env {
		env[k] = v
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([][2]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, [2]string{k, env[k]})
	}
	return out
}

func (in Inner) validate() error {
	for name, p := range map[string]string{
		"NodeModules": in.NodeModules, "PackageDir": in.PackageDir, "NodeDir": in.NodeDir, "Self": in.Self,
	} {
		if p == "" || !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return fmt.Errorf("sandbox: %s must be a clean absolute path, got %q", name, p)
		}
	}
	if filepath.Base(in.NodeModules) != "node_modules" {
		return fmt.Errorf("sandbox: NodeModules %q isn't a node_modules folder", in.NodeModules)
	}
	if !under(in.PackageDir, in.NodeModules) || in.PackageDir == in.NodeModules {
		return fmt.Errorf("sandbox: PackageDir %q isn't a package inside %q", in.PackageDir, in.NodeModules)
	}
	if len(in.Command) == 0 {
		return errors.New("sandbox: no command")
	}
	if in.Path != "" {
		for _, dir := range strings.Split(in.Path, ":") {
			if !filepath.IsAbs(dir) {
				return fmt.Errorf("sandbox: PATH entry %q isn't an absolute path", dir)
			}
		}
	}
	for k := range in.Env {
		if !envName.MatchString(k) {
			return fmt.Errorf("sandbox: invalid environment variable name %q", k)
		}
		for _, reserved := range sandboxVars {
			if k == reserved {
				return fmt.Errorf("sandbox: %s is set by the sandbox itself", k)
			}
		}
	}
	return nil
}

// lifetimeFlags are shared by both sandboxes.
var lifetimeFlags = []string{
	"--die-with-parent", // nothing outlives guardpm
	"--new-session",     // no keystroke injection into the terminal (TIOCSTI)
	"--clearenv",        // start from an empty environment (D9)
}

// systemView is what both sandboxes see of the system: programs and
// libraries, CA certificates and the node installation, all read-only, plus
// fresh /proc and /dev and a private, empty /tmp.
func systemView(nodeDir string) []string {
	a := []string{
		"--ro-bind", "/usr", "/usr",
		"--symlink", "usr/bin", "/bin",
		"--symlink", "usr/sbin", "/sbin",
		"--symlink", "usr/lib", "/lib",
		"--symlink", "usr/lib64", "/lib64",
		// Debian/Ubuntu/RHEL route cc, c++, awk… through these symlinks;
		// without them those tools are dangling links (found in M12: node-gyp
		// failed with "cc: No such file or directory"). Symlinks only.
		"--ro-bind-try", "/etc/alternatives", "/etc/alternatives",
		// CA certificates, wherever this distribution keeps them.
		"--ro-bind-try", "/etc/ssl", "/etc/ssl",
		"--ro-bind-try", "/etc/ca-certificates", "/etc/ca-certificates",
		"--ro-bind-try", "/etc/pki", "/etc/pki",
		"--proc", "/proc",
		"--dev", "/dev",
		"--tmpfs", "/tmp",
	}
	if prefix := filepath.Dir(nodeDir); !under(prefix, "/usr") {
		a = append(a, "--ro-bind", prefix, prefix) // e.g. /opt/hostedtoolcache/node/26.14.0/x64
	}
	return a
}

// under reports whether p is dir or inside it.
func under(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, dir+"/")
}
