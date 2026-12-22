package sandbox

import (
	"slices"
	"strings"
	"testing"
)

func base() Inner {
	return Inner{
		NodeModules: "/home/dev/app/node_modules",
		PackageDir:  "/home/dev/app/node_modules/esbuild",
		NodeDir:     "/usr/local/bin",
		Self:        "/home/dev/go/bin/guardpm",
		Hardening:   true,
		Command:     []string{"/bin/sh", "-c", "node install.js"},
	}
}

func args(t *testing.T, in Inner) []string {
	t.Helper()
	a, err := in.Args()
	if err != nil {
		t.Fatalf("Args: %v", err)
	}
	return a
}

// mount is one filesystem operation from the argument list.
type mount struct{ op, src, dst string }

// mounts extracts every mount-like operation, in order, up to "--".
func mounts(a []string) []mount {
	var out []mount
	for i := 0; i < len(a) && a[i] != "--"; i++ {
		switch a[i] {
		case "--bind", "--ro-bind", "--ro-bind-try", "--symlink":
			out = append(out, mount{a[i], a[i+1], a[i+2]})
			i += 2
		case "--proc", "--dev", "--tmpfs", "--dir", "--remount-ro":
			out = append(out, mount{op: a[i], dst: a[i+1]})
			i++
		case "--setenv":
			i += 2
		case "--chdir":
			i++
		}
	}
	return out
}

func index(ms []mount, op, dst string) int {
	return slices.IndexFunc(ms, func(m mount) bool { return m.op == op && m.dst == dst })
}

// The review focus of M11: exactly what the sandbox can see, and that only
// the package's own folder is writable.
func TestMountListIsExactlyTheSpec(t *testing.T) {
	got := mounts(args(t, base()))
	want := []mount{
		{"--ro-bind", "/usr", "/usr"},
		{"--symlink", "usr/bin", "/bin"},
		{"--symlink", "usr/sbin", "/sbin"},
		{"--symlink", "usr/lib", "/lib"},
		{"--symlink", "usr/lib64", "/lib64"},
		{"--ro-bind-try", "/etc/alternatives", "/etc/alternatives"},
		{"--ro-bind-try", "/etc/os-release", "/etc/os-release"},
		{"--ro-bind-try", "/etc/alpine-release", "/etc/alpine-release"},
		{"--ro-bind-try", "/etc/ssl", "/etc/ssl"},
		{"--ro-bind-try", "/etc/ca-certificates", "/etc/ca-certificates"},
		{"--ro-bind-try", "/etc/pki", "/etc/pki"},
		{"--proc", "", "/proc"},
		{"--dev", "", "/dev"},
		{"--tmpfs", "", "/tmp"},
		{"--ro-bind", "/home/dev/go/bin/guardpm", InsideSelf},
		{"--ro-bind", "/home/dev/app/node_modules", "/home/dev/app/node_modules"},
		{"--bind", "/home/dev/app/node_modules/esbuild", "/home/dev/app/node_modules/esbuild"},
		{"--ro-bind-try", "/home/dev/app/node_modules/esbuild/node_modules", "/home/dev/app/node_modules/esbuild/node_modules"},
		{"--dir", "", InsideHome},
		{"--remount-ro", "", "/"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("mount list changed; every mount is visible to malware, so update this test only deliberately.\n got: %v\nwant: %v", got, want)
	}
}

func TestOnlyThePackageFolderIsWritable(t *testing.T) {
	ms := mounts(args(t, base()))
	var writable []string
	for _, m := range ms {
		if m.op == "--bind" {
			writable = append(writable, m.dst)
		}
	}
	if !slices.Equal(writable, []string{"/home/dev/app/node_modules/esbuild"}) {
		t.Errorf("writable host folders = %v, want only the package's own", writable)
	}
	// Order: the writable bind must come after the read-only node_modules
	// (or the read-only mount would cover it), and the root is made
	// read-only after everything is mounted.
	if index(ms, "--bind", "/home/dev/app/node_modules/esbuild") < index(ms, "--ro-bind", "/home/dev/app/node_modules") {
		t.Error("the package folder is bound before node_modules, so node_modules' read-only mount would hide it")
	}
	// Its nested packages are other packages: read-only, mounted after (on
	// top of) the writable package folder (M13).
	if index(ms, "--ro-bind-try", "/home/dev/app/node_modules/esbuild/node_modules") < index(ms, "--bind", "/home/dev/app/node_modules/esbuild") {
		t.Error("the package's nested node_modules isn't read-only on top of its writable folder")
	}
	if index(ms, "--remount-ro", "/") != len(ms)-1 {
		t.Error("--remount-ro / must be the last filesystem operation")
	}
}

func TestNeverMountsSecretsOrTheProject(t *testing.T) {
	for _, m := range mounts(args(t, base())) {
		for _, forbidden := range []string{"/mnt", "/root", "/run", "/var", "/home/dev/app"} {
			src := m.src
			if src == "" {
				src = m.dst
			}
			if src == forbidden || strings.HasPrefix(src, forbidden+"/") && !strings.HasPrefix(src, "/home/dev/app/node_modules") {
				t.Errorf("%s %s: mounts %s, which must never be visible (spec D7)", m.op, m.dst, forbidden)
			}
		}
		if m.src == "/home/dev" || m.src == "/home" || m.src == "/" || m.src == "/etc" {
			t.Errorf("%s mounts %s wholesale", m.op, m.src)
		}
	}
}

func TestFlags(t *testing.T) {
	a := args(t, base())
	for _, f := range []string{"--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent", "--new-session", "--clearenv"} {
		if !slices.Contains(a, f) {
			t.Errorf("missing %s", f)
		}
	}
	if slices.Contains(a, "--share-net") {
		t.Error("the inner sandbox must have no network of its own (D8)")
	}
	// --clearenv must come before every --setenv, or it would wipe them.
	if slices.Index(a, "--clearenv") > slices.Index(a, "--setenv") {
		t.Error("--clearenv after --setenv")
	}
	if i := slices.Index(a, "--chdir"); i < 0 || a[i+1] != "/home/dev/app/node_modules/esbuild" {
		t.Error("must run in the package's own folder")
	}
	tail := a[slices.Index(a, "--")+1:]
	if !slices.Equal(tail, []string{"/bin/sh", "-c", "node install.js"}) {
		t.Errorf("command = %v", tail)
	}
}

func TestOldBubblewrapDropsOnlyTheHardening(t *testing.T) {
	in := base()
	in.Hardening = false
	a := args(t, in)
	if slices.Contains(a, "--disable-userns") {
		t.Error("--disable-userns passed to a bubblewrap that doesn't have it (spec D18, U2)")
	}
	withHardening := args(t, base())
	withHardening = slices.DeleteFunc(withHardening, func(s string) bool { return s == "--disable-userns" })
	if !slices.Equal(a, withHardening) {
		t.Error("dropping --disable-userns changed something else")
	}
}

func TestEnvironmentIsCleanAndSorted(t *testing.T) {
	in := base()
	in.Env = map[string]string{"npm_lifecycle_event": "postinstall", "SHARP_X": "1"}
	a := args(t, in)
	var got []string
	for i := 0; i < len(a); i++ {
		if a[i] == "--setenv" {
			got = append(got, a[i+1]+"="+a[i+2])
			i += 2
		}
	}
	want := []string{
		"HOME=" + InsideHome,
		"LANG=C.UTF-8",
		"PATH=/usr/local/bin:/usr/local/bin:/usr/bin:/bin",
		"SHARP_X=1",
		"TMPDIR=/tmp",
		"npm_lifecycle_event=postinstall",
	}
	if !slices.Equal(got, want) {
		t.Errorf("env = %v\nwant %v", got, want)
	}
}

// npm's PATH for the script, with its node_modules/.bin folders and
// node-gyp launcher, replaces the default (M13).
func TestNpmsPathReplacesTheDefault(t *testing.T) {
	in := base()
	in.Path = "/home/dev/app/node_modules/esbuild/node_modules/.bin:/home/dev/app/node_modules/.bin:/usr/local/lib/node_modules/npm/node_modules/@npmcli/run-script/lib/node-gyp-bin:/usr/local/bin:/usr/bin:/bin"
	a := args(t, in)
	if i := slices.Index(a, "PATH"); i < 1 || a[i-1] != "--setenv" || a[i+1] != in.Path {
		t.Errorf("PATH isn't npm's: %v", a)
	}
}

func TestNodeOutsideUsrIsMounted(t *testing.T) {
	in := base()
	in.NodeDir = "/opt/hostedtoolcache/node/26.14.0/x64/bin"
	ms := mounts(args(t, in))
	if index(ms, "--ro-bind", "/opt/hostedtoolcache/node/26.14.0/x64") < 0 {
		t.Errorf("node's installation outside /usr isn't mounted: %v", ms)
	}
	for _, m := range ms {
		if m.op == "--bind" && strings.HasPrefix(m.dst, "/opt") {
			t.Error("node's installation must be read-only")
		}
	}
}

func TestInvalidSpecs(t *testing.T) {
	tests := map[string]func(*Inner){
		"relative node_modules":     func(in *Inner) { in.NodeModules = "node_modules" },
		"not a node_modules folder": func(in *Inner) { in.NodeModules = "/home/dev/app" },
		"package outside node_modules": func(in *Inner) {
			in.PackageDir = "/home/dev/app/src"
		},
		"package is node_modules itself": func(in *Inner) { in.PackageDir = in.NodeModules },
		"sibling prefix trick":           func(in *Inner) { in.PackageDir = "/home/dev/app/node_modules_evil/x" },
		"unclean path":                   func(in *Inner) { in.PackageDir = "/home/dev/app/node_modules/x/../../../.." },
		"no command":                     func(in *Inner) { in.Command = nil },
		"override PATH":                  func(in *Inner) { in.Env = map[string]string{"PATH": "/evil"} },
		"relative PATH entry":            func(in *Inner) { in.Path = "/usr/bin:bin" },
		"empty PATH entry (= cwd)":       func(in *Inner) { in.Path = "/usr/bin::/bin" },
		"trailing empty PATH entry":      func(in *Inner) { in.Path = "/usr/bin:" },
		"override HOME":                  func(in *Inner) { in.Env = map[string]string{"HOME": "/home/dev"} },
		"bad variable name":              func(in *Inner) { in.Env = map[string]string{"A=B": "x"} },
		"no guardpm binary":              func(in *Inner) { in.Self = "" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			in := base()
			mutate(&in)
			if _, err := in.Args(); err == nil {
				t.Error("Args accepted an invalid spec")
			}
		})
	}
}

func TestParseVersion(t *testing.T) {
	tests := []struct {
		in      string
		want    Version
		wantErr bool
	}{
		{"bubblewrap 0.9.0\n", Version{0, 9, 0}, false},
		{"bubblewrap 0.6.1", Version{0, 6, 1}, false},
		{"bubblewrap 0.10", Version{0, 10, 0}, false},
		{"bwrap version 0.9.0", Version{}, true},
		{"bubblewrap x.y", Version{}, true},
		{"", Version{}, true},
	}
	for _, tt := range tests {
		got, err := ParseVersion(tt.in)
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("ParseVersion(%q) = %v, %v; want %v, err=%v", tt.in, got, err, tt.want, tt.wantErr)
		}
	}
	for v, want := range map[Version]bool{{0, 6, 1}: false, {0, 8, 0}: true, {0, 9, 0}: true, {1, 0, 0}: true, {0, 7, 99}: false} {
		if v.AtLeast(MinHardening) != want {
			t.Errorf("%v.AtLeast(0.8.0) = %v", v, !want)
		}
	}
}
