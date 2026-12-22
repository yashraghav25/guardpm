package sandbox

import (
	"slices"
	"strings"
	"testing"
)

func outerBase() Outer {
	return Outer{
		ProjectDir: "/home/dev/app",
		RunDir:     "/tmp/guardpm-run-123",
		PlanFile:   "/tmp/guardpm-run-123/plan.json",
		NodeDir:    "/usr/local/bin",
		Self:       "/home/dev/go/bin/guardpm",
		Env:        map[string]string{"npm_config_cache": "/tmp/guardpm-run-123/npm-cache"},
		Command:    []string{"npm", "rebuild", "--script-shell=" + ShimPath, "--dangerously-allow-all-scripts"},
	}
}

func outerArgs(t *testing.T, o Outer) []string {
	t.Helper()
	a, err := o.Args()
	if err != nil {
		t.Fatalf("Args: %v", err)
	}
	return a
}

// The M12 review focus: spec D6's view, exactly.
func TestOuterMountListIsExactlyTheSpec(t *testing.T) {
	got := mounts(outerArgs(t, outerBase()))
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
		{"--symlink", InsideSelf, ShimPath},
		{"--ro-bind", "/tmp/guardpm-run-123/passwd", "/etc/passwd"},
		{"--ro-bind", "/tmp/guardpm-run-123/group", "/etc/group"},
		{"--bind", "/tmp/guardpm-run-123", "/tmp/guardpm-run-123"},
		{"--ro-bind", "/tmp/guardpm-run-123/plan.json", "/tmp/guardpm-run-123/plan.json"},
		{"--ro-bind", "/home/dev/app/package.json", "/home/dev/app/package.json"},
		{"--ro-bind", "/home/dev/app/package-lock.json", "/home/dev/app/package-lock.json"},
		{"--ro-bind-try", "/home/dev/app/npm-shrinkwrap.json", "/home/dev/app/npm-shrinkwrap.json"},
		{"--bind", "/home/dev/app/node_modules", "/home/dev/app/node_modules"},
		{"--remount-ro", "", "/"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("outer mount list changed; every mount is visible to every install script.\n got: %v\nwant: %v", got, want)
	}
}

func TestOuterWritableAreOnlyNodeModulesAndTheRunFolder(t *testing.T) {
	var writable []string
	for _, m := range mounts(outerArgs(t, outerBase())) {
		if m.op == "--bind" {
			writable = append(writable, m.dst)
		}
	}
	if !slices.Equal(writable, []string{"/tmp/guardpm-run-123", "/home/dev/app/node_modules"}) {
		t.Errorf("writable = %v", writable)
	}
}

// M13: the plan the shim trusts is read-only, although it lives in the
// writable run folder. bwrap applies mounts in order, so the read-only one
// must come after the run folder's.
func TestOuterPlanIsReadOnly(t *testing.T) {
	ms := mounts(outerArgs(t, outerBase()))
	plan := index(ms, "--ro-bind", "/tmp/guardpm-run-123/plan.json")
	if plan < 0 || plan < index(ms, "--bind", "/tmp/guardpm-run-123") {
		t.Errorf("the plan isn't mounted read-only over the run folder: %v", ms)
	}
}

func TestOuterNeverMountsWhatSpecD6Forbids(t *testing.T) {
	a := outerArgs(t, outerBase())
	for _, m := range mounts(a) {
		if m.op != "--bind" && m.op != "--ro-bind" && m.op != "--ro-bind-try" {
			continue // only binds expose a host path (tmpfs, proc, symlinks and remount-ro don't)
		}
		src := m.src
		for _, forbidden := range []string{"/mnt", "/root", "/run", "/var", "/home/dev/.npmrc", "/home/dev/app/.npmrc", "/home/dev/app/.env", "/home/dev/app/src"} {
			if src == forbidden || strings.HasPrefix(src, forbidden+"/") {
				t.Errorf("%s mounts %s (spec D6 never mounts it)", m.op, forbidden)
			}
		}
		if src == "/home/dev" || src == "/home/dev/app" || src == "/home" || src == "/" || src == "/etc" {
			t.Errorf("%s mounts %s wholesale", m.op, src)
		}
	}
	if slices.Contains(a, "--disable-userns") {
		t.Error("the outer sandbox must allow user namespaces: the inner sandboxes start inside it (M2, M3)")
	}
	for _, f := range []string{"--unshare-all", "--unshare-user", "--die-with-parent", "--new-session", "--clearenv"} {
		if !slices.Contains(a, f) {
			t.Errorf("missing %s", f)
		}
	}
	if slices.Contains(a, "--share-net") {
		t.Error("the outer sandbox has no network of its own (D8)")
	}
}

func TestOuterEnvironment(t *testing.T) {
	a := outerArgs(t, outerBase())
	env := map[string]string{}
	for i := 0; i < len(a); i++ {
		if a[i] == "--setenv" {
			env[a[i+1]] = a[i+2]
			i += 2
		}
	}
	want := map[string]string{
		"HOME":             "/tmp/guardpm-run-123/home",
		"PATH":             "/usr/local/bin:/usr/local/bin:/usr/bin:/bin",
		"TMPDIR":           "/tmp",
		"LANG":             "C.UTF-8",
		ProjectEnv:         "/home/dev/app",
		PlanEnv:            "/tmp/guardpm-run-123/plan.json",
		"npm_config_cache": "/tmp/guardpm-run-123/npm-cache",
	}
	if len(env) != len(want) {
		t.Errorf("env = %v, want exactly %v", env, want)
	}
	for k, v := range want {
		if env[k] != v {
			t.Errorf("%s = %q, want %q", k, env[k], v)
		}
	}
	if i := slices.Index(a, "--chdir"); i < 0 || a[i+1] != "/home/dev/app" {
		t.Error("npm must run in the project folder")
	}
}

func TestOuterInvalidSpecs(t *testing.T) {
	tests := map[string]func(*Outer){
		"run folder inside the project": func(o *Outer) { o.RunDir = "/home/dev/app/.guardpm" },
		"project inside the run folder": func(o *Outer) { o.ProjectDir = "/tmp/guardpm-run-123/app" },
		"project is the root":           func(o *Outer) { o.ProjectDir = "/" },
		"relative project":              func(o *Outer) { o.ProjectDir = "app" },
		"no command":                    func(o *Outer) { o.Command = nil },
		"override the project variable": func(o *Outer) { o.Env = map[string]string{ProjectEnv: "/elsewhere"} },
		"override the plan variable":    func(o *Outer) { o.Env = map[string]string{PlanEnv: "/tmp/forged.json"} },
		"no plan":                       func(o *Outer) { o.PlanFile = "" },
		"plan outside the run folder":   func(o *Outer) { o.PlanFile = "/home/dev/app/plan.json" },
		"plan is the run folder":        func(o *Outer) { o.PlanFile = o.RunDir },
		"plan sneaks out with ..":       func(o *Outer) { o.PlanFile = "/tmp/guardpm-run-123/../plan.json" },
		"override HOME":                 func(o *Outer) { o.Env = map[string]string{"HOME": "/home/dev"} },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			o := outerBase()
			mutate(&o)
			if _, err := o.Args(); err == nil {
				t.Error("Args accepted an invalid spec")
			}
		})
	}
}

func TestOuterNodeOutsideUsr(t *testing.T) {
	o := outerBase()
	o.NodeDir = "/opt/hostedtoolcache/node/26.14.0/x64/bin"
	if index(mounts(outerArgs(t, o)), "--ro-bind", "/opt/hostedtoolcache/node/26.14.0/x64") < 0 {
		t.Error("node (and npm beside it) outside /usr isn't mounted")
	}
}
