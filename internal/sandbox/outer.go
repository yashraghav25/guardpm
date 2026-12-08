package sandbox

import (
	"errors"
	"fmt"
	"path/filepath"
	"sort"
)

// ShimPath is the script shell npm is given inside the outer sandbox: a
// symlink to the guardpm binary, which acts as the shim when invoked under
// this name (npm calls `<shell> -c <script>` and allows no extra arguments).
const ShimPath = "/opt/guardpm/guardpm-shim"

// ShimName is the basename that makes guardpm act as the shim.
const ShimName = "guardpm-shim"

// ProjectEnv tells the shim which folder is the project itself, so it can
// recognise (and defer) the project's own scripts (spec D7, M1 S1).
const ProjectEnv = "GUARDPM_PROJECT"

// PlanEnv tells the shim where the run plan is (package runplan, M13).
const PlanEnv = "GUARDPM_PLAN"

// Outer describes the sandbox `npm rebuild` runs in (spec D6). Its paths
// inside are the same as on the host, so npm's working directories match.
type Outer struct {
	// ProjectDir is the project (absolute). Only package.json, the lockfile
	// and node_modules are mounted; source and .env files stay invisible.
	ProjectDir string
	// RunDir is guardpm's private run folder (absolute, outside the project):
	// npm's config, cache and fake HOME, the passwd/group files, and later
	// the run log, sockets and decoy homes. Mounted read-write.
	RunDir string
	// PlanFile is the run plan inside RunDir (package runplan): what the shim
	// identifies packages against. It's mounted read-only on top of the
	// writable run folder, so nothing inside can change it.
	PlanFile string
	// ProxySocket is the outer sandbox's own proxy socket, inside RunDir (so
	// already mounted): npm's way to the network, with the union of every
	// package's hosts (spec D8). Empty: no route to the network at all.
	ProxySocket string
	// NodeDir is the folder holding the node binary (npm lives beside it).
	NodeDir string
	// Self is the host path of the guardpm binary.
	Self string
	// Env adds variables to the clean environment.
	Env map[string]string
	// Command is what runs inside, in ProjectDir.
	Command []string
}

// Args returns the bwrap arguments for the outer sandbox. Unlike the inner
// sandbox it must leave user namespaces available (no --disable-userns),
// because the per-package sandboxes are created from inside it (M2, M3).
func (o Outer) Args() ([]string, error) {
	if err := o.validate(); err != nil {
		return nil, err
	}
	p := func(name string) string { return filepath.Join(o.ProjectDir, name) }
	a := []string{"--unshare-all", "--unshare-user"}
	a = append(a, lifetimeFlags...)
	a = append(a, systemView(o.NodeDir)...)
	a = append(a,
		"--ro-bind", o.Self, InsideSelf,
		"--symlink", InsideSelf, ShimPath,
		// A minimal passwd/group naming only this user, generated in the
		// run folder (the host's files list every account).
		"--ro-bind", filepath.Join(o.RunDir, "passwd"), "/etc/passwd",
		"--ro-bind", filepath.Join(o.RunDir, "group"), "/etc/group",
		"--bind", o.RunDir, o.RunDir,
		"--ro-bind", o.PlanFile, o.PlanFile, // after the run folder, so it wins
		// From the project, only what npm rebuild needs. Not .npmrc (it could
		// change npm's behaviour), not source, not .env.
		"--ro-bind", p("package.json"), p("package.json"),
		"--ro-bind", p("package-lock.json"), p("package-lock.json"),
		"--ro-bind-try", p("npm-shrinkwrap.json"), p("npm-shrinkwrap.json"),
		"--bind", p("node_modules"), p("node_modules"),
		"--remount-ro", "/",
	)
	for _, kv := range o.environment() {
		a = append(a, "--setenv", kv[0], kv[1])
	}
	a = append(a, "--chdir", o.ProjectDir, "--")
	return append(a, forwarded(o.ProxySocket, o.Command)...), nil
}

// forwarded runs command under __forward when the sandbox has a proxy
// socket (spec D8): its loopback ProxyListen leads to that socket.
func forwarded(socket string, command []string) []string {
	if socket == "" {
		return command
	}
	return append([]string{InsideSelf, "__forward", "--socket", socket, "--listen", ProxyListen, "--"}, command...)
}

// HomeDir is the outer sandbox's HOME, inside the run folder.
func (o Outer) HomeDir() string { return filepath.Join(o.RunDir, "home") }

func (o Outer) environment() [][2]string {
	env := map[string]string{
		"PATH":     o.NodeDir + ":/usr/local/bin:/usr/bin:/bin",
		"HOME":     o.HomeDir(),
		"TMPDIR":   "/tmp",
		"LANG":     "C.UTF-8",
		ProjectEnv: o.ProjectDir,
		PlanEnv:    o.PlanFile,
	}
	for k, v := range o.Env {
		env[k] = v
	}
	if o.ProxySocket != "" {
		for k, v := range proxyEnv {
			env[k] = v
		}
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

func (o Outer) validate() error {
	for name, p := range map[string]string{
		"ProjectDir": o.ProjectDir, "RunDir": o.RunDir, "PlanFile": o.PlanFile, "NodeDir": o.NodeDir, "Self": o.Self,
	} {
		if p == "" || !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return fmt.Errorf("sandbox: %s must be a clean absolute path, got %q", name, p)
		}
	}
	if o.ProjectDir == "/" || under(o.RunDir, o.ProjectDir) || under(o.ProjectDir, o.RunDir) {
		return fmt.Errorf("sandbox: the run folder %q and the project %q must be separate", o.RunDir, o.ProjectDir)
	}
	if !under(o.PlanFile, o.RunDir) || o.PlanFile == o.RunDir {
		return fmt.Errorf("sandbox: the plan %q must be a file inside the run folder %q", o.PlanFile, o.RunDir)
	}
	if o.ProxySocket != "" && (!under(o.ProxySocket, o.RunDir) || o.ProxySocket == o.RunDir || filepath.Clean(o.ProxySocket) != o.ProxySocket) {
		return fmt.Errorf("sandbox: the proxy socket %q must be inside the run folder %q", o.ProxySocket, o.RunDir)
	}
	if len(o.Command) == 0 {
		return errors.New("sandbox: no command")
	}
	for k := range o.Env {
		if !envName.MatchString(k) {
			return fmt.Errorf("sandbox: invalid environment variable name %q", k)
		}
		if Reserved(k) || k == ProjectEnv || k == PlanEnv {
			return fmt.Errorf("sandbox: %s is set by the sandbox itself", k)
		}
	}
	return nil
}
