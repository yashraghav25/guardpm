package doctor

import (
	"errors"
	"io/fs"
	"slices"
	"strings"
)

// fakeHost is a scriptable machine. healthyHost returns one that passes every
// check (modelled on the WSL2 dev box from the spike); tests then break one
// thing at a time.
type fakeHost struct {
	goos, arch, kernel string
	euid               int
	cwd                string
	env                map[string]string
	files              map[string]string // ReadFile and Exists
	paths              map[string]string // LookPath: name → path
	links              map[string]string // EvalSymlinks: path → real path

	bwrapVersion string // printed by `bwrap --version`
	sandboxErr   string // stderr of every sandbox start; "" = success
	nestedErr    string // stderr of nested starts only
	hardeningErr string // stderr of starts using --disable-userns only
	nodeVersion  string
	npmVersion   string

	landlockABI int
	landlockErr error

	ran [][]string // every Run call, for assertions
}

func healthyHost() *fakeHost {
	return &fakeHost{
		goos: "linux", arch: "amd64", kernel: "6.18.58.1-microsoft-standard-WSL2",
		euid: 1000,
		cwd:  "/home/dev/projects/app",
		env:  map[string]string{},
		files: map[string]string{
			"/proc/sys/user/max_user_namespaces": "31189\n",
			"/proc/self/status":                  "Name:\tguardpm\nSeccomp:\t0\nSeccomp_filters:\t0\n",
			"/proc/1/cgroup":                     "0::/init.scope\n",
			"/usr/local/include/node/node.h":     "",
		},
		paths: map[string]string{
			"bwrap": "/usr/bin/bwrap",
			"node":  "/usr/local/bin/node",
			"npm":   "/usr/local/bin/npm",
		},
		links: map[string]string{
			"/usr/local/bin/npm": "/usr/local/lib/node_modules/npm/bin/npm-cli.js",
		},
		bwrapVersion: "0.9.0",
		nodeVersion:  "v26.14.0",
		npmVersion:   "11.21.3",
		landlockABI:  7,
	}
}

// ciRun1Host is GitHub's ubuntu-24.04 runner as found in M3 CI run 1:
// AppArmor restricts user namespaces and no profile lets bwrap through.
func ciRun1Host() *fakeHost {
	h := healthyHost()
	h.kernel = "7.0.0-1020-azure"
	h.cwd = "/home/runner/work/guardpm/guardpm"
	h.files["/proc/sys/kernel/apparmor_restrict_unprivileged_userns"] = "1\n"
	h.sandboxErr = "bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted\n"
	return h
}

func (f *fakeHost) GOOS() string          { return f.goos }
func (f *fakeHost) GOARCH() string        { return f.arch }
func (f *fakeHost) KernelRelease() string { return f.kernel }
func (f *fakeHost) Geteuid() int          { return f.euid }
func (f *fakeHost) Getwd() (string, error) {
	return f.cwd, nil
}
func (f *fakeHost) Getenv(k string) string { return f.env[k] }

func (f *fakeHost) ReadFile(p string) ([]byte, error) {
	if s, ok := f.files[p]; ok {
		return []byte(s), nil
	}
	return nil, fs.ErrNotExist
}

func (f *fakeHost) Exists(p string) bool { _, ok := f.files[p]; return ok }

func (f *fakeHost) LookPath(name string) (string, error) {
	if p, ok := f.paths[name]; ok {
		return p, nil
	}
	return "", errors.New("executable file not found in $PATH")
}

func (f *fakeHost) EvalSymlinks(p string) (string, error) {
	if r, ok := f.links[p]; ok {
		return r, nil
	}
	return p, nil
}

func (f *fakeHost) LandlockABI() (int, error) { return f.landlockABI, f.landlockErr }

var errExit1 = errors.New("exit status 1")

func (f *fakeHost) Run(name string, args ...string) (string, string, error) {
	f.ran = append(f.ran, append([]string{name}, args...))
	switch {
	case strings.HasSuffix(name, "bwrap") && slices.Equal(args, []string{"--version"}):
		return "bubblewrap " + f.bwrapVersion + "\n", "", nil
	case strings.HasSuffix(name, "bwrap"):
		nested := slices.Contains(args, name) // the outer sandbox runs bwrap again
		switch {
		case f.sandboxErr != "":
			return "", f.sandboxErr, errExit1
		case nested && f.nestedErr != "":
			return "", f.nestedErr, errExit1
		case slices.Contains(args, "--disable-userns") && f.hardeningErr != "":
			return "", f.hardeningErr, errExit1
		}
		return "", "", nil
	case strings.HasSuffix(name, "node"):
		return f.nodeVersion + "\n", "", nil
	case strings.HasSuffix(name, "npm"):
		return f.npmVersion + "\n", "", nil
	}
	return "", "", errors.New("fakeHost: unexpected command " + name)
}
