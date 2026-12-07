// Package doctor checks whether this machine can run guardpm's sandboxes and,
// for anything that's missing, explains the cause and the fix (spec D12, D18;
// milestone M5).
//
// Sandbox support is checked functionally: doctor starts real, minimal bwrap
// sandboxes with the flags guardpm uses. Unprivileged code can't read which
// AppArmor profiles are loaded, so testing behaviour is the only reliable way
// to know (spec D18). Only when that fails does doctor read sysctls, seccomp
// state and container markers to explain why.
package doctor

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

// Status of one check.
type Status int

const (
	OK      Status = iota
	Warn           // guardpm runs, but something is degraded or untested
	Fail           // guardpm can't run until this is fixed
	Skipped        // not checked, because a check it depends on failed
)

// Result is one row of the doctor report.
type Result struct {
	Name   string
	Status Status
	Detail string // what was found
	Cause  string // why it's a problem (Warn/Fail), when known
	Fix    string // what to do about it (Warn/Fail)
}

// Report is the ordered list of results.
type Report struct {
	Results []Result
}

// Failed reports whether any check failed; guardpm can't run if so.
func (r Report) Failed() bool { return r.Count(Fail) > 0 }

// Count returns how many results have the given status.
func (r Report) Count(s Status) int {
	n := 0
	for _, res := range r.Results {
		if res.Status == s {
			n++
		}
	}
	return n
}

// Row names, in report order.
const (
	namePlatform  = "Platform"
	nameUser      = "Running as"
	nameProject   = "Project folder"
	nameBwrap     = "bubblewrap"
	nameUserNS    = "User namespaces"
	nameNested    = "Nested sandbox"
	nameHardening = "Inner hardening"
	nameLandlock  = "Landlock"
	nameNode      = "Node.js"
	nameNpm       = "npm"
	nameHeaders   = "Node headers"
)

// Versions the spike verified guardpm's assumptions against (spec D1, M1).
const (
	verifiedNpmMajor = 11
	minNpmMajor      = 7 // first npm to write lockfile v2 (spec D4)
)

// minHardeningBwrap is the first bubblewrap with --disable-userns (spec D18, U2).
var minHardeningBwrap = [3]int{0, 8, 0}

// Check runs every check against h, in order.
func Check(h Host) Report {
	c := &checker{h: h}
	if !c.platform() {
		return c.rep
	}
	c.user()
	c.project()
	if c.bubblewrap() {
		if c.userNamespaces() {
			if c.nested() {
				c.hardening()
			} else {
				c.skip(nameHardening, nameNested)
			}
		} else {
			c.skip(nameNested, nameUserNS)
			c.skip(nameHardening, nameUserNS)
		}
	} else {
		c.skip(nameUserNS, nameBwrap)
		c.skip(nameNested, nameBwrap)
		c.skip(nameHardening, nameBwrap)
	}
	c.landlock()
	if prefix, ok := c.node(); ok {
		c.npm()
		c.headers(prefix)
	} else {
		c.npm()
		c.skip(nameHeaders, nameNode)
	}
	return c.rep
}

type checker struct {
	h   Host
	rep Report
	wsl bool

	bwrapPath    string
	bwrapVersion [3]int
}

func (c *checker) add(r Result) Result {
	c.rep.Results = append(c.rep.Results, r)
	return r
}

func (c *checker) skip(name, needs string) {
	c.add(Result{Name: name, Status: Skipped, Detail: fmt.Sprintf("skipped: needs %q", needs)})
}

func (c *checker) platform() bool {
	if goos := c.h.GOOS(); goos != "linux" {
		c.add(Result{Name: namePlatform, Status: Fail,
			Detail: goos + " is not supported",
			Fix:    "guardpm runs on Linux only; on Windows, use it inside WSL2 (spec D1)"})
		return false
	}
	kernel := c.h.KernelRelease()
	c.wsl = strings.Contains(strings.ToLower(kernel), "microsoft")
	detail := fmt.Sprintf("linux/%s, kernel %s", c.h.GOARCH(), kernel)
	if c.wsl {
		detail += " (WSL2)"
	}
	c.add(Result{Name: namePlatform, Status: OK, Detail: detail})
	return true
}

func (c *checker) user() {
	uid := c.h.Geteuid()
	if uid == 0 {
		c.add(Result{Name: nameUser, Status: Fail,
			Detail: "root",
			Cause:  "guardpm refuses to run as root (spec D14)",
			Fix:    "run guardpm as your normal user; only `guardpm setup` needs sudo"})
		return
	}
	c.add(Result{Name: nameUser, Status: OK, Detail: fmt.Sprintf("uid %d (not root)", uid)})
}

func (c *checker) project() {
	wd, err := c.h.Getwd()
	if err != nil {
		c.add(Result{Name: nameProject, Status: Fail, Detail: "can't read the current folder: " + err.Error()})
		return
	}
	if underMnt(wd) {
		cause := "guardpm never mounts /mnt into its sandboxes (spec D6, D14)"
		if c.wsl {
			cause = "on WSL that's the Windows drive: slow, with unreliable permissions, and never mounted into sandboxes (spec D6, D14)"
		}
		c.add(Result{Name: nameProject, Status: Fail, Detail: wd + " is under /mnt", Cause: cause,
			Fix: "move the project into the Linux filesystem, e.g. ~/projects"})
		return
	}
	c.add(Result{Name: nameProject, Status: OK, Detail: wd})
}

func (c *checker) bubblewrap() bool {
	p, err := c.h.LookPath("bwrap")
	if err != nil {
		c.add(Result{Name: nameBwrap, Status: Fail, Detail: "not installed",
			Fix: "install bubblewrap 0.8.0 or newer, e.g. `sudo apt install bubblewrap`"})
		return false
	}
	if real, err := c.h.EvalSymlinks(p); err == nil {
		p = real
	}
	out, _, err := c.h.Run(p, "--version")
	if err != nil {
		c.add(Result{Name: nameBwrap, Status: Fail, Detail: p + " doesn't run: " + err.Error(),
			Fix: "reinstall bubblewrap"})
		return false
	}
	v, err := parseBwrapVersion(out)
	if err != nil {
		c.add(Result{Name: nameBwrap, Status: Fail, Detail: err.Error(), Fix: "reinstall bubblewrap"})
		return false
	}
	c.bwrapPath, c.bwrapVersion = p, v
	c.add(Result{Name: nameBwrap, Status: OK, Detail: fmt.Sprintf("%s at %s", formatVersion(v), p)})
	return true
}

func (c *checker) userNamespaces() bool {
	_, stderr, err := c.h.Run(c.bwrapPath, c.sandbox(nil, "/usr/bin/true")...)
	restricted := sysctl(c.h, "kernel/apparmor_restrict_unprivileged_userns") == "1"
	if err == nil {
		detail := "bwrap can create an isolated sandbox (user, network, PID and mount namespaces)"
		if restricted {
			detail += "; AppArmor's user-namespace restriction is active and bwrap is allowed through it"
		}
		c.add(Result{Name: nameUserNS, Status: OK, Detail: detail})
		return true
	}
	cause, fix := explainNamespaceFailure(c.h)
	c.add(Result{Name: nameUserNS, Status: Fail,
		Detail: "bwrap could not start a sandbox: " + firstLine(stderr, err),
		Cause:  cause, Fix: fix})
	return false
}

func (c *checker) nested() bool {
	inner := append([]string{c.bwrapPath}, c.sandbox(nil, "/usr/bin/true")...)
	_, stderr, err := c.h.Run(c.bwrapPath, c.sandbox(nil, inner...)...)
	if err != nil {
		c.add(Result{Name: nameNested, Status: Fail,
			Detail: "one sandbox works, but a sandbox inside it doesn't: " + firstLine(stderr, err),
			Cause:  "guardpm runs each install script in a sandbox nested inside the one running npm (spec D3)",
			Fix:    "please report this with the full `guardpm doctor` output; the spike verified nesting on WSL2 and Ubuntu 22.04/24.04 (docs/spike-results.md)"})
		return false
	}
	c.add(Result{Name: nameNested, Status: OK, Detail: "a sandbox can start inside a sandbox, as guardpm's per-script sandboxes need"})
	return true
}

func (c *checker) hardening() {
	if less(c.bwrapVersion, minHardeningBwrap) {
		c.add(Result{Name: nameHardening, Status: Warn,
			Detail: "unavailable with " + formatVersion(c.bwrapVersion),
			Cause:  "--disable-userns arrived in bubblewrap 0.8.0; without it, scripts can still create their own namespaces (containment of secrets, files and network is unaffected)",
			Fix:    "upgrade bubblewrap to 0.8.0 or newer; until then guardpm runs without this hardening and says so in every report (spec D18)"})
		return
	}
	inner := append([]string{c.bwrapPath}, c.sandbox([]string{"--unshare-user", "--disable-userns"}, "/usr/bin/true")...)
	_, stderr, err := c.h.Run(c.bwrapPath, c.sandbox(nil, inner...)...)
	if err != nil {
		c.add(Result{Name: nameHardening, Status: Fail,
			Detail: "the inner sandbox can't start with --disable-userns: " + firstLine(stderr, err),
			Fix:    "please report this with the full `guardpm doctor` output"})
		return
	}
	c.add(Result{Name: nameHardening, Status: OK, Detail: "--disable-userns works: scripts can't create namespaces of their own"})
}

func (c *checker) landlock() {
	abi, err := c.h.LandlockABI()
	if err != nil {
		c.add(Result{Name: nameLandlock, Status: Fail,
			Detail: "not available: " + err.Error(),
			Cause:  "guardpm uses Landlock to limit which programs scripts can run and where they can write (spec D7); it needs Linux 5.13+ with Landlock enabled",
			Fix:    "use a newer kernel, or add landlock to the kernel's lsm= boot parameter"})
		return
	}
	c.add(Result{Name: nameLandlock, Status: OK, Detail: fmt.Sprintf("ABI %d", abi)})
}

// node checks Node.js and returns its installation prefix (for headers).
func (c *checker) node() (prefix string, ok bool) {
	p, err := c.h.LookPath("node")
	if err != nil {
		c.add(Result{Name: nameNode, Status: Fail, Detail: "not found on PATH",
			Fix: fmt.Sprintf("install Node.js inside Linux (guardpm is verified with Node 26 / npm %d)", verifiedNpmMajor)})
		return "", false
	}
	real := p
	if r, err := c.h.EvalSymlinks(p); err == nil {
		real = r
	}
	if underMnt(real) {
		c.add(Result{Name: nameNode, Status: Fail, Detail: "node resolves to " + real + ", on the Windows drive",
			Cause: "WSL is putting the Windows PATH first",
			Fix:   "install Node.js inside Linux, and set `appendWindowsPath = false` under [interop] in /etc/wsl.conf"})
		return "", false
	}
	out, _, err := c.h.Run(real, "--version")
	if err != nil {
		c.add(Result{Name: nameNode, Status: Fail, Detail: real + " doesn't run: " + err.Error(), Fix: "reinstall Node.js"})
		return "", false
	}
	c.add(Result{Name: nameNode, Status: OK, Detail: fmt.Sprintf("%s at %s", strings.TrimSpace(out), real)})
	return filepath.Dir(filepath.Dir(real)), true
}

func (c *checker) npm() {
	p, err := c.h.LookPath("npm")
	if err != nil {
		c.add(Result{Name: nameNpm, Status: Fail, Detail: "not found on PATH",
			Fix: fmt.Sprintf("install npm %d (it ships with Node.js)", verifiedNpmMajor)})
		return
	}
	if real, err := c.h.EvalSymlinks(p); err == nil && underMnt(real) {
		c.add(Result{Name: nameNpm, Status: Fail, Detail: "npm resolves to " + real + ", on the Windows drive",
			Cause: "WSL is putting the Windows PATH first",
			Fix:   "install Node.js inside Linux, and set `appendWindowsPath = false` under [interop] in /etc/wsl.conf"})
		return
	}
	out, _, err := c.h.Run(p, "--version")
	if err != nil {
		c.add(Result{Name: nameNpm, Status: Fail, Detail: p + " doesn't run: " + err.Error(), Fix: "reinstall npm"})
		return
	}
	ver := strings.TrimSpace(out)
	major, err := strconv.Atoi(strings.SplitN(ver, ".", 2)[0])
	switch {
	case err != nil:
		c.add(Result{Name: nameNpm, Status: Fail, Detail: fmt.Sprintf("unrecognised version %q", ver), Fix: "reinstall npm"})
	case major < minNpmMajor:
		c.add(Result{Name: nameNpm, Status: Fail, Detail: "npm " + ver,
			Cause: fmt.Sprintf("guardpm needs lockfile v2 or newer, which npm %d+ writes (spec D4)", minNpmMajor),
			Fix:   fmt.Sprintf("upgrade to npm %d", verifiedNpmMajor)})
	case major != verifiedNpmMajor:
		c.add(Result{Name: nameNpm, Status: Warn, Detail: "npm " + ver,
			Cause: fmt.Sprintf("guardpm's assumptions about npm were verified with npm %d (spec D1, spike M1)", verifiedNpmMajor),
			Fix:   fmt.Sprintf("use npm %d, or re-run spike/npm-probes/run.sh against this npm", verifiedNpmMajor)})
	default:
		c.add(Result{Name: nameNpm, Status: OK, Detail: "npm " + ver})
	}
}

func (c *checker) headers(prefix string) {
	h := filepath.Join(prefix, "include", "node", "node.h")
	if c.h.Exists(h) {
		c.add(Result{Name: nameHeaders, Status: OK, Detail: "found under " + prefix + " (native addons build offline)"})
		return
	}
	c.add(Result{Name: nameHeaders, Status: Warn, Detail: "not found at " + h,
		Cause: "node-gyp would download them from nodejs.org, so native-addon packages would need network access (spec D6)",
		Fix:   "install Node.js from the official tarball (it includes headers), or grant such packages `--net nodejs.org`"})
}

// explainNamespaceFailure works out why bwrap couldn't create its
// namespaces. bwrap prints the same message for several causes (M2 T5), so
// this reads the facts instead of parsing the error.
func explainNamespaceFailure(h Host) (cause, fix string) {
	container := containerHint(h)
	seccomp := seccompMode(h)
	switch {
	case sysctl(h, "kernel/apparmor_restrict_unprivileged_userns") == "1":
		return "this host restricts unprivileged user namespaces (kernel.apparmor_restrict_unprivileged_userns=1), so AppArmor strips bwrap's capabilities inside them",
			"run once: `sudo guardpm setup` (installs an AppArmor profile that lets bwrap create user namespaces; spec D18)"
	case sysctl(h, "user/max_user_namespaces") == "0":
		return "user namespaces are disabled (user.max_user_namespaces=0)",
			"set user.max_user_namespaces to a non-zero value, e.g. `sudo sysctl -w user.max_user_namespaces=15000`, and persist it in /etc/sysctl.d/"
	case sysctl(h, "kernel/unprivileged_userns_clone") == "0":
		return "unprivileged user namespaces are disabled (kernel.unprivileged_userns_clone=0)",
			"`sudo sysctl -w kernel.unprivileged_userns_clone=1`, and persist it in /etc/sysctl.d/"
	case container != "" && seccomp == "2":
		return "running inside a container (" + container + ") whose seccomp profile blocks creating namespaces; Docker's default profile does",
			"run guardpm on the host or a CI virtual machine, or give the container a seccomp profile that allows unshare and clone with CLONE_NEWUSER"
	case seccomp == "2":
		return "a seccomp filter on this process blocks creating namespaces",
			"run guardpm outside whatever sandbox applies that filter"
	case container != "":
		return "running inside a container (" + container + "), which commonly blocks nested namespaces",
			"run guardpm on the host or a CI virtual machine, or allow user namespaces in the container"
	}
	return "not identified (no namespace sysctl, seccomp filter or container marker explains it)",
		"check that this kernel allows unprivileged user namespaces; when reporting an issue, include the full `guardpm doctor` output"
}

// sandbox builds bwrap arguments with the flags both of guardpm's sandbox
// layers use (spec D6/D7, verified in M2), followed by extra and cmd.
func (c *checker) sandbox(extra []string, cmd ...string) []string {
	a := []string{
		"--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
		"--ro-bind", "/usr", "/usr",
		"--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
		"--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
	}
	// A nested sandbox runs bwrap from inside the outer one, so bwrap must be
	// visible there. /usr already covers the usual install location.
	if dir := filepath.Dir(c.bwrapPath); !strings.HasPrefix(dir+"/", "/usr/") {
		a = append(a, "--ro-bind", dir, dir)
	}
	a = append(a, extra...)
	a = append(a, "--")
	return append(a, cmd...)
}

func sysctl(h Host, name string) string {
	b, err := h.ReadFile("/proc/sys/" + name)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// seccompMode returns the "Seccomp:" field of /proc/self/status: 0 none,
// 1 strict, 2 filter.
func seccompMode(h Host) string {
	b, err := h.ReadFile("/proc/self/status")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "Seccomp:"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// containerHint names the container runtime we appear to be in, or "".
func containerHint(h Host) string {
	switch {
	case h.Exists("/.dockerenv"):
		return "Docker"
	case h.Exists("/run/.containerenv"):
		return "Podman"
	case h.Getenv("container") != "":
		return h.Getenv("container")
	}
	if b, err := h.ReadFile("/proc/1/cgroup"); err == nil {
		cg := string(b)
		for _, m := range []struct{ marker, name string }{
			{"kubepods", "Kubernetes"}, {"docker", "Docker"}, {"containerd", "containerd"}, {"lxc", "LXC"},
		} {
			if strings.Contains(cg, m.marker) {
				return m.name
			}
		}
	}
	return ""
}

func underMnt(path string) bool { return path == "/mnt" || strings.HasPrefix(path, "/mnt/") }

func firstLine(stderr string, err error) string {
	if s := strings.TrimSpace(stderr); s != "" {
		line, _, _ := strings.Cut(s, "\n")
		return line
	}
	if err != nil {
		return err.Error()
	}
	return "no error output"
}

// parseBwrapVersion parses `bwrap --version` output ("bubblewrap 0.9.0").
func parseBwrapVersion(out string) ([3]int, error) {
	var v [3]int
	fields := strings.Fields(out)
	if len(fields) != 2 || fields[0] != "bubblewrap" {
		return v, fmt.Errorf("unrecognised `bwrap --version` output %q", strings.TrimSpace(out))
	}
	parts := strings.Split(fields[1], ".")
	if len(parts) < 2 || len(parts) > 3 {
		return v, fmt.Errorf("unrecognised bubblewrap version %q", fields[1])
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return v, fmt.Errorf("unrecognised bubblewrap version %q", fields[1])
		}
		v[i] = n
	}
	return v, nil
}

func formatVersion(v [3]int) string { return fmt.Sprintf("bubblewrap %d.%d.%d", v[0], v[1], v[2]) }

func less(a, b [3]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}
