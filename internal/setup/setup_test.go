package setup

import (
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yashraghav25/guardpm/packaging/apparmor"
)

// ---- fake system ---------------------------------------------------------------

type fakeFile struct {
	data []byte
	mode fs.FileMode
}

type fakeInfo struct {
	name string
	f    *fakeFile
}

func (i fakeInfo) Name() string       { return i.name }
func (i fakeInfo) Size() int64        { return int64(len(i.f.data)) }
func (i fakeInfo) Mode() fs.FileMode  { return i.f.mode }
func (i fakeInfo) ModTime() time.Time { return time.Time{} }
func (i fakeInfo) IsDir() bool        { return i.f.mode.IsDir() }
func (i fakeInfo) Sys() any           { return nil }

type fakeSystem struct {
	goos  string
	euid  int
	files map[string]*fakeFile
	paths map[string]string // LookPath
	links map[string]string // EvalSymlinks

	checkErr, loadErr, unloadErr string // apparmor_parser stderr per mode; "" = success

	runs    [][]string // program + args, in order
	stdins  []string
	writes  []string
	removes []string
}

const parser = "/usr/sbin/apparmor_parser"

// restrictedHost is GitHub's ubuntu-24.04 runner under sudo: AppArmor on,
// the restriction active, no profile installed yet.
func restrictedHost() *fakeSystem {
	return &fakeSystem{
		goos: "linux",
		euid: 0,
		files: map[string]*fakeFile{
			apparmorEnabled: {data: []byte("Y\n")},
			restrictSysctl:  {data: []byte("1\n")},
		},
		paths: map[string]string{"bwrap": "/usr/bin/bwrap", "apparmor_parser": parser},
		links: map[string]string{},
	}
}

func (f *fakeSystem) GOOS() string                { return f.goos }
func (f *fakeSystem) Geteuid() int                { return f.euid }
func (f *fakeSystem) Executable() (string, error) { return "/usr/local/bin/guardpm", nil }

func (f *fakeSystem) ReadFile(p string) ([]byte, error) {
	if ff, ok := f.files[p]; ok {
		return ff.data, nil
	}
	return nil, fs.ErrNotExist
}

func (f *fakeSystem) Lstat(p string) (fs.FileInfo, error) {
	if ff, ok := f.files[p]; ok {
		return fakeInfo{name: p, f: ff}, nil
	}
	return nil, fs.ErrNotExist
}

func (f *fakeSystem) LookPath(name string) (string, error) {
	if p, ok := f.paths[name]; ok {
		return p, nil
	}
	return "", errors.New("not found")
}

func (f *fakeSystem) EvalSymlinks(p string) (string, error) {
	if r, ok := f.links[p]; ok {
		return r, nil
	}
	return p, nil
}

func (f *fakeSystem) WriteFileAtomic(p string, data []byte, perm fs.FileMode) error {
	f.writes = append(f.writes, p)
	f.files[p] = &fakeFile{data: slices.Clone(data), mode: perm}
	return nil
}

func (f *fakeSystem) Remove(p string) error {
	f.removes = append(f.removes, p)
	if _, ok := f.files[p]; !ok {
		return fs.ErrNotExist
	}
	delete(f.files, p)
	return nil
}

func (f *fakeSystem) Run(name, stdin string, args ...string) (string, string, error) {
	f.runs = append(f.runs, append([]string{name}, args...))
	f.stdins = append(f.stdins, stdin)
	fail := func(msg string) (string, string, error) {
		if msg == "" {
			return "", "", nil
		}
		return "", msg, errors.New("exit status 1")
	}
	switch {
	case slices.Contains(args, "-Q"):
		return fail(f.checkErr)
	case slices.Contains(args, "-r"):
		return fail(f.loadErr)
	case slices.Contains(args, "-R"):
		return fail(f.unloadErr)
	}
	return "", "", errors.New("fakeSystem: unexpected command")
}

// ---- helpers -----------------------------------------------------------------

func run(t *testing.T, sys *fakeSystem, opt Options) (string, error) {
	t.Helper()
	var out strings.Builder
	err := Run(sys, opt, &out)
	assertOnlyProfilePathTouched(t, sys)
	return out.String(), err
}

// The core safety property: whatever happens, setup changes no file other
// than ProfilePath and runs no program other than apparmor_parser.
func assertOnlyProfilePathTouched(t *testing.T, sys *fakeSystem) {
	t.Helper()
	for _, p := range append(slices.Clone(sys.writes), sys.removes...) {
		if p != ProfilePath {
			t.Errorf("touched %s; setup may only touch %s", p, ProfilePath)
		}
	}
	for _, r := range sys.runs {
		if r[0] != parser {
			t.Errorf("ran %v; setup may only run apparmor_parser", r)
		}
	}
}

func installed(sys *fakeSystem) (string, bool) {
	f, ok := sys.files[ProfilePath]
	if !ok {
		return "", false
	}
	return string(f.data), true
}

func modes(sys *fakeSystem) []string {
	var m []string
	for _, r := range sys.runs {
		m = append(m, strings.Join(r[1:], " "))
	}
	return m
}

func mustContain(t *testing.T, what, s string, subs ...string) {
	t.Helper()
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			t.Errorf("%s doesn't contain %q:\n%s", what, sub, s)
		}
	}
}

// ---- install -------------------------------------------------------------------

func TestInstallOnRestrictedHost(t *testing.T) {
	sys := restrictedHost()
	out, err := run(t, sys, Options{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	got, ok := installed(sys)
	if !ok || got != apparmor.Profile {
		t.Fatalf("installed profile differs from the embedded one:\n%s", got)
	}
	if mode := sys.files[ProfilePath].mode; mode != 0o644 {
		t.Errorf("mode = %v, want 0644", mode)
	}
	if want := []string{"-Q -K", "-r " + ProfilePath}; !slices.Equal(modes(sys), want) {
		t.Errorf("apparmor_parser calls = %v, want %v (validate, then load)", modes(sys), want)
	}
	if sys.stdins[0] != apparmor.Profile {
		t.Error("validation didn't receive the profile on stdin")
	}
	mustContain(t, "output", out,
		"kernel.apparmor_restrict_unprivileged_userns=1",
		"1. check the profile", "2. write the file:     "+ProfilePath, "3. load it",
		"only the `userns` permission, and only to /usr/bin/bwrap",
		"    userns,", // the profile itself is shown
		"guardpm doctor", "sudo guardpm setup --uninstall")
}

func TestNotNeeded(t *testing.T) {
	tests := []struct {
		name   string
		setup  func(*fakeSystem)
		reason string
	}{
		{"apparmor disabled (e.g. WSL2)", func(s *fakeSystem) { s.files[apparmorEnabled].data = []byte("N\n") }, "AppArmor isn't enabled"},
		{"no apparmor module", func(s *fakeSystem) { delete(s.files, apparmorEnabled) }, "AppArmor isn't enabled"},
		{"restriction off (e.g. Ubuntu 22.04)", func(s *fakeSystem) { s.files[restrictSysctl].data = []byte("0\n") }, "doesn't restrict"},
		{"restriction sysctl absent", func(s *fakeSystem) { delete(s.files, restrictSysctl) }, "doesn't restrict"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sys := restrictedHost()
			sys.euid = 1000 // saying "not needed" doesn't need root
			tt.setup(sys)
			out, err := run(t, sys, Options{})
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			mustContain(t, "output", out, "Not needed: ", tt.reason, "Nothing was changed.")
			if len(sys.runs)+len(sys.writes)+len(sys.removes) > 0 {
				t.Errorf("changed something: runs %v writes %v removes %v", sys.runs, sys.writes, sys.removes)
			}
		})
	}
}

func TestNotNeededMentionsLeftoverProfile(t *testing.T) {
	sys := restrictedHost()
	sys.files[restrictSysctl].data = []byte("0\n")
	sys.files[ProfilePath] = &fakeFile{data: []byte(apparmor.Profile)}
	out, err := run(t, sys, Options{})
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, "output", out, "still installed", "--uninstall")
}

func TestInstallRequiresRoot(t *testing.T) {
	sys := restrictedHost()
	sys.euid = 1001
	_, err := run(t, sys, Options{})
	if err == nil {
		t.Fatal("expected a refusal")
	}
	mustContain(t, "error", err.Error(), "needs root", "sudo /usr/local/bin/guardpm setup")
	if len(sys.runs)+len(sys.writes) > 0 {
		t.Errorf("acted without root: runs %v writes %v", sys.runs, sys.writes)
	}
}

func TestValidationFailureChangesNothing(t *testing.T) {
	sys := restrictedHost()
	sys.checkErr = "AppArmor parser error at line 11: syntax error\n"
	_, err := run(t, sys, Options{})
	if err == nil {
		t.Fatal("expected an error")
	}
	mustContain(t, "error", err.Error(), "rejected the profile", "nothing was changed", "syntax error")
	if len(sys.writes) > 0 || slices.Contains(modes(sys), "-r "+ProfilePath) {
		t.Errorf("acted after a failed validation: writes %v, calls %v", sys.writes, modes(sys))
	}
}

func TestLoadFailureRemovesNewFile(t *testing.T) {
	sys := restrictedHost()
	sys.loadErr = "apparmor_parser: Unable to replace \"guardpm-bwrap\".  Permission denied\n"
	_, err := run(t, sys, Options{})
	if err == nil {
		t.Fatal("expected an error")
	}
	mustContain(t, "error", err.Error(), "previous state was restored", "Unable to replace")
	if _, ok := installed(sys); ok {
		t.Error("the new profile was left behind after loading failed")
	}
}

func TestLoadFailureRestoresPreviousFile(t *testing.T) {
	sys := restrictedHost()
	sys.loadErr = "load failed\n"
	sys.files[ProfilePath] = &fakeFile{data: []byte("# an older guardpm-bwrap\n")}
	if _, err := run(t, sys, Options{}); err == nil {
		t.Fatal("expected an error")
	}
	if got, _ := installed(sys); got != "# an older guardpm-bwrap\n" {
		t.Errorf("previous file not restored, got:\n%s", got)
	}
}

func TestInstallIsIdempotent(t *testing.T) {
	sys := restrictedHost()
	sys.files[ProfilePath] = &fakeFile{data: []byte(apparmor.Profile)}
	out, err := run(t, sys, Options{})
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, "output", out, "already installed and identical")
	if got, _ := installed(sys); got != apparmor.Profile {
		t.Error("profile changed")
	}
	if !slices.Contains(modes(sys), "-r "+ProfilePath) {
		t.Error("an identical profile should still be (re)loaded")
	}
}

func TestInstallReplacesDifferentFile(t *testing.T) {
	sys := restrictedHost()
	sys.files[ProfilePath] = &fakeFile{data: []byte("# hand-edited\n")}
	out, err := run(t, sys, Options{})
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, "output", out, "replacing an existing, different file")
	if got, _ := installed(sys); got != apparmor.Profile {
		t.Error("profile not replaced")
	}
}

func TestRefusesNonRegularTarget(t *testing.T) {
	for _, mode := range []fs.FileMode{fs.ModeSymlink | 0o777, fs.ModeDir | 0o755} {
		t.Run(mode.String(), func(t *testing.T) {
			sys := restrictedHost()
			sys.files[ProfilePath] = &fakeFile{mode: mode}
			for _, opt := range []Options{{}, {Uninstall: true}} {
				_, err := run(t, sys, opt)
				if err == nil || !strings.Contains(err.Error(), "isn't a regular file") {
					t.Errorf("uninstall=%v: err = %v, want a refusal", opt.Uninstall, err)
				}
			}
			if len(sys.writes)+len(sys.removes)+len(sys.runs) > 0 {
				t.Errorf("touched a non-regular target: writes %v removes %v runs %v", sys.writes, sys.removes, sys.runs)
			}
		})
	}
}

func TestBwrapElsewhereAdjustsOnlyThePath(t *testing.T) {
	sys := restrictedHost()
	sys.paths["bwrap"] = "/usr/local/bin/bwrap"
	sys.links["/usr/local/bin/bwrap"] = "/opt/bubblewrap/bin/bwrap"
	out, err := run(t, sys, Options{})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := installed(sys)
	mustContain(t, "profile", got,
		"profile guardpm-bwrap /opt/bubblewrap/bin/bwrap flags=(unconfined) {",
		"# Path adjusted by `guardpm setup`")
	if strings.Contains(got, "/usr/bin/bwrap flags") {
		t.Error("profile still names /usr/bin/bwrap")
	}
	// Everything else is the embedded profile.
	want := strings.Replace(apparmor.Profile, "/usr/bin/bwrap flags", "/opt/bubblewrap/bin/bwrap flags", 1)
	if !strings.HasSuffix(got, want) {
		t.Errorf("more than the path changed:\n%s", got)
	}
	mustContain(t, "output", out, "Note: bubblewrap is at /opt/bubblewrap/bin/bwrap")
}

func TestRefusesUnsafeBwrapPath(t *testing.T) {
	for _, p := range []string{"/opt/my tools/bwrap", "/opt/{a,b}/bwrap", `/opt/"q"/bwrap`, "relative/bwrap", "/opt/../usr/bin/bwrap", "/opt/b*/bwrap"} {
		t.Run(p, func(t *testing.T) {
			sys := restrictedHost()
			sys.paths["bwrap"] = p
			_, err := run(t, sys, Options{})
			if err == nil || !strings.Contains(err.Error(), "can't safely be written") {
				t.Errorf("err = %v, want a refusal", err)
			}
			if len(sys.writes) > 0 {
				t.Error("wrote a profile for an unsafe path")
			}
		})
	}
}

func TestMissingPrograms(t *testing.T) {
	t.Run("bubblewrap", func(t *testing.T) {
		sys := restrictedHost()
		delete(sys.paths, "bwrap")
		_, err := run(t, sys, Options{})
		if err == nil || !strings.Contains(err.Error(), "bubblewrap is not installed") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("apparmor_parser", func(t *testing.T) {
		sys := restrictedHost()
		delete(sys.paths, "apparmor_parser")
		_, err := run(t, sys, Options{})
		if err == nil || !strings.Contains(err.Error(), "apparmor_parser is not installed") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("apparmor_parser off PATH but in /usr/sbin", func(t *testing.T) {
		sys := restrictedHost()
		delete(sys.paths, "apparmor_parser")
		sys.files[parser] = &fakeFile{mode: 0o755}
		if _, err := run(t, sys, Options{}); err != nil {
			t.Errorf("err = %v, want it to find %s", err, parser)
		}
	})
}

func TestNonLinux(t *testing.T) {
	sys := restrictedHost()
	sys.goos = "darwin"
	if _, err := run(t, sys, Options{}); err == nil || !strings.Contains(err.Error(), "Linux only") {
		t.Errorf("err = %v", err)
	}
}

// ---- uninstall -----------------------------------------------------------------

func TestUninstall(t *testing.T) {
	sys := restrictedHost()
	sys.files[ProfilePath] = &fakeFile{data: []byte(apparmor.Profile)}
	out, err := run(t, sys, Options{Uninstall: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := installed(sys); ok {
		t.Error("profile file still present")
	}
	if want := []string{"-R " + ProfilePath}; !slices.Equal(modes(sys), want) {
		t.Errorf("apparmor_parser calls = %v, want %v", modes(sys), want)
	}
	mustContain(t, "output", out, "1. unload the profile", "2. remove the file", "Removed.", "sudo guardpm setup")
}

func TestUninstallContinuesWhenProfileWasNotLoaded(t *testing.T) {
	sys := restrictedHost()
	sys.files[ProfilePath] = &fakeFile{data: []byte(apparmor.Profile)}
	sys.unloadErr = "apparmor_parser: Unable to remove \"guardpm-bwrap\".  Profile doesn't exist\n"
	out, err := run(t, sys, Options{Uninstall: true})
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, "output", out, "Note: unloading reported", "Profile doesn't exist", "Removed.")
	if _, ok := installed(sys); ok {
		t.Error("profile file still present")
	}
}

func TestUninstallNothingInstalled(t *testing.T) {
	sys := restrictedHost()
	sys.euid = 1000 // no root needed to find there's nothing to do
	out, err := run(t, sys, Options{Uninstall: true})
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, "output", out, "Nothing to uninstall")
	if len(sys.runs)+len(sys.removes) > 0 {
		t.Error("acted with nothing installed")
	}
}

func TestUninstallRequiresRoot(t *testing.T) {
	sys := restrictedHost()
	sys.euid = 1000
	sys.files[ProfilePath] = &fakeFile{data: []byte(apparmor.Profile)}
	_, err := run(t, sys, Options{Uninstall: true})
	if err == nil {
		t.Fatal("expected a refusal")
	}
	mustContain(t, "error", err.Error(), "sudo /usr/local/bin/guardpm setup --uninstall")
	if len(sys.removes)+len(sys.runs) > 0 {
		t.Error("acted without root")
	}
}
