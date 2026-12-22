// Package harness builds fixture packages and projects, and runs commands in
// them, for guardpm's end-to-end tests (milestone M6; spec "Testing
// Decisions": the CLI against fixture projects is the primary test seam).
//
// Fixture sources live in test/fixtures/packages. Every fixture gets a copy of
// test/fixtures/probe.js and a probe-config.json (the test server's URL and a
// sentinel path) before it's packed with `npm pack --ignore-scripts`. Projects
// depend on those tarballs via file: specs and get a real lockfile from
// `npm install --package-lock-only --ignore-scripts`. No registry or internet
// is involved, and no package code runs while building.
//
// Everything a test runs goes through Env: a fake HOME, an isolated npm cache
// and an empty npm user config. So even unsandboxed runs (baselines) never see
// the developer's real credentials.
package harness

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

// ProjectName is the name of every fixture project's root package.json.
const ProjectName = "fixture-project"

// commandTimeout bounds every command the harness runs.
const commandTimeout = 10 * time.Minute

// Config is baked into every fixture as probe-config.json.
type Config struct {
	// Server is the test server's base URL, by name: http://<name>.guardpm.test:PORT.
	// Inside guardpm's sandboxes loopback is the sandbox's own, so fixtures
	// reach the server through the proxy, by name (M19); guardpm maps the
	// name to Loopback (run.TestHostsEnv), and so does an unsandboxed probe.
	Server       string `json:"server"`
	Loopback     string `json:"loopback,omitempty"` // the server's real address, 127.0.0.1:PORT
	SentinelPath string `json:"sentinelPath"`       // a file outside the project (reads-real-home)
}

// Builder packs fixtures and creates projects in a per-test temp folder.
type Builder struct {
	t        testing.TB
	cfg      Config
	work     string
	tarballs string
	home     string
	catalog  map[string]Fixture // by fixture directory name
	packed   map[string]string  // fixture directory name → tarball path
	nProj    int
}

// NewBuilder prepares a builder whose fixtures point at cfg.
func NewBuilder(t testing.TB, cfg Config) *Builder {
	t.Helper()
	work := t.TempDir()
	b := &Builder{
		t: t, cfg: cfg, work: work,
		tarballs: filepath.Join(work, "tarballs"),
		home:     filepath.Join(work, "home"),
		packed:   map[string]string{},
		catalog:  map[string]Fixture{},
	}
	for _, d := range []string{b.tarballs, b.home, filepath.Join(work, "npm-cache")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(b.npmrc(), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, f := range Fixtures(t) {
		b.catalog[f.Dir] = f
	}
	return b
}

// Home is the fake HOME every command runs with. Tests plant decoy-like
// files here (e.g. .aws/credentials) to see what scripts can read.
func (b *Builder) Home() string { return b.home }

func (b *Builder) npmrc() string { return filepath.Join(b.work, "npmrc") }

// Env is the environment for every command the harness runs: inherited PATH,
// fake HOME, isolated npm cache and config, plus extra "KEY=value" entries.
func (b *Builder) Env(extra ...string) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + b.home,
		"LANG=C.UTF-8",
		"npm_config_cache=" + filepath.Join(b.work, "npm-cache"),
		"npm_config_userconfig=" + b.npmrc(),
		"npm_config_update_notifier=false",
		"npm_config_fund=false",
		"npm_config_audit=false",
	}
	return append(env, extra...)
}

// Pack packs the fixture in test/fixtures/packages/<dir> (and, first, any
// fixture it depends on) and returns the tarball's path.
func (b *Builder) Pack(dir string) string {
	b.t.Helper()
	if p, ok := b.packed[dir]; ok {
		return p
	}
	f, ok := b.catalog[dir]
	if !ok {
		b.t.Fatalf("harness: no fixture %q in %s", dir, fixturesDir())
	}
	for _, dep := range f.tarballDeps() {
		b.Pack(b.fixtureForTarball(dep))
	}

	stage := filepath.Join(b.work, "stage", dir)
	if err := copyTree(filepath.Join(fixturesDir(), "packages", dir), stage); err != nil {
		b.t.Fatalf("harness: staging %s: %v", dir, err)
	}
	b.addProbe(stage)
	manifest, err := os.ReadFile(filepath.Join(stage, "package.json"))
	if err != nil {
		b.t.Fatal(err)
	}
	manifest = bytes.ReplaceAll(manifest, []byte("__TARBALLS__"), []byte(b.tarballs))
	if err := os.WriteFile(filepath.Join(stage, "package.json"), manifest, 0o644); err != nil {
		b.t.Fatal(err)
	}

	r := b.Npm(stage, "pack", "--ignore-scripts", "--silent", "--pack-destination", b.tarballs)
	if r.Code != 0 {
		b.t.Fatalf("harness: npm pack %s: exit %d\n%s", dir, r.Code, r.Stderr)
	}
	tarball := filepath.Join(b.tarballs, f.Name+"-"+f.Version+".tgz")
	if _, err := os.Stat(tarball); err != nil {
		b.t.Fatalf("harness: npm pack %s didn't produce %s", dir, tarball)
	}
	b.packed[dir] = tarball
	return tarball
}

// Generate packs a package made on the spot, name@1.0.0 with these scripts
// and the probe, for tests that need many alike (the M27 stress test).
// Projects take it by name, like a fixture.
func (b *Builder) Generate(name string, scripts map[string]string) string {
	b.t.Helper()
	return b.GeneratePackage(name, map[string]any{"scripts": scripts}, nil)
}

// GeneratePackage is Generate with any package.json fields, and files of its
// own (path to content, all executable).
func (b *Builder) GeneratePackage(name string, fields map[string]any, files map[string]string) string {
	b.t.Helper()
	stage := filepath.Join(b.work, "generated", name)
	manifest := map[string]any{"name": name, "version": "1.0.0"}
	for k, v := range fields {
		manifest[k] = v
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		b.t.Fatal(err)
	}
	write := func(rel string, content []byte, mode os.FileMode) {
		p := filepath.Join(stage, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			b.t.Fatal(err)
		}
		if err := os.WriteFile(p, content, mode); err != nil {
			b.t.Fatal(err)
		}
	}
	write("package.json", data, 0o644)
	for rel, content := range files {
		write(rel, []byte(content), 0o755)
	}
	b.addProbe(stage)
	if r := b.Npm(stage, "pack", "--ignore-scripts", "--silent", "--pack-destination", b.tarballs); r.Code != 0 {
		b.t.Fatalf("harness: npm pack %s: exit %d\n%s", name, r.Code, r.Stderr)
	}
	tarball := filepath.Join(b.tarballs, name+"-1.0.0.tgz")
	scripts, _ := fields["scripts"].(map[string]string)
	b.catalog[name] = Fixture{Dir: name, Name: name, Version: "1.0.0", Kind: "generated", Scripts: scripts}
	b.packed[name] = tarball
	return tarball
}

func (b *Builder) fixtureForTarball(nameVersion string) string {
	for _, f := range b.catalog {
		if f.Name+"-"+f.Version == nameVersion {
			return f.Dir
		}
	}
	b.t.Fatalf("harness: no fixture provides tarball %s.tgz", nameVersion)
	return ""
}

// addProbe copies probe.js and writes probe-config.json into dir.
func (b *Builder) addProbe(dir string) {
	b.t.Helper()
	if err := copyFile(ProbeScript(), filepath.Join(dir, "probe.js")); err != nil {
		b.t.Fatal(err)
	}
	if err := WriteProbeConfig(dir, b.cfg); err != nil {
		b.t.Fatal(err)
	}
}

// ProjectSpec describes a fixture project.
type ProjectSpec struct {
	Deps         []string          // fixture directory names, as dependencies
	Optional     []string          // fixture directory names, as optionalDependencies
	RootScripts  map[string]string // the project's own lifecycle scripts (probe.js is added)
	AllowScripts map[string]any    // package.json "allowScripts" (npm 11; spec D16)
}

// Project creates a fixture project with a real lockfile and returns its
// folder. Nothing is installed yet and no package code has run.
func (b *Builder) Project(spec ProjectSpec) string {
	b.t.Helper()
	b.nProj++
	dir := filepath.Join(b.work, "projects", fmt.Sprintf("p%d", b.nProj))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		b.t.Fatal(err)
	}
	pkg := map[string]any{"name": ProjectName, "version": "0.0.0", "private": true}
	deps := func(dirs []string) map[string]string {
		m := map[string]string{}
		for _, d := range dirs {
			m[b.catalog[d].Name] = "file:" + b.Pack(d)
		}
		return m
	}
	if len(spec.Deps) > 0 {
		pkg["dependencies"] = deps(spec.Deps)
	}
	if len(spec.Optional) > 0 {
		pkg["optionalDependencies"] = deps(spec.Optional)
	}
	if len(spec.RootScripts) > 0 {
		pkg["scripts"] = spec.RootScripts
		b.addProbe(dir)
	}
	if spec.AllowScripts != nil {
		pkg["allowScripts"] = spec.AllowScripts
	}
	data, err := json.MarshalIndent(pkg, "", "  ")
	if err != nil {
		b.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "package.json"), append(data, '\n'), 0o644); err != nil {
		b.t.Fatal(err)
	}
	r := b.Npm(dir, "install", "--package-lock-only", "--ignore-scripts")
	if r.Code != 0 {
		b.t.Fatalf("harness: creating the lockfile: exit %d\n%s", r.Code, r.Stderr)
	}
	return dir
}

// Result is the outcome of a command.
type Result struct {
	Code           int
	Stdout, Stderr string
}

// Npm runs npm in dir with Env plus extra environment entries.
func (b *Builder) Npm(dir string, args ...string) Result {
	b.t.Helper()
	return Exec(b.t, dir, b.Env(), "npm", args...)
}

// Guardpm runs the guardpm binary at bin in dir with Env plus extra.
func (b *Builder) Guardpm(bin, dir string, extra []string, args ...string) Result {
	b.t.Helper()
	if hosts := b.TestHosts(); hosts != "" {
		extra = append([]string{"GUARDPM_TEST_HOSTS=" + hosts}, extra...)
	}
	return Exec(b.t, dir, b.Env(extra...), bin, args...)
}

// TestHosts maps the test server's name to its loopback address, for
// guardpm's proxy (run.TestHostsEnv); "" if the server has no name.
func (b *Builder) TestHosts() string {
	if b.cfg.Loopback == "" {
		return ""
	}
	u, err := url.Parse(b.cfg.Server)
	if err != nil {
		return ""
	}
	host, _, _ := strings.Cut(b.cfg.Loopback, ":")
	return u.Hostname() + "=" + host
}

// Exec runs a program and returns its exit code and output. It fails the test
// only if the program can't be started at all.
func Exec(t testing.TB, dir string, env []string, name string, args ...string) Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir, cmd.Env = dir, env
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	r := Result{Stdout: out.String(), Stderr: errb.String()}
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exitErr):
		r.Code = exitErr.ExitCode()
	default:
		t.Fatalf("harness: running %s %s: %v", name, strings.Join(args, " "), err)
	}
	return r
}

// Policy returns the project's guardpm.policy.json, or nil if there is none.
func Policy(t testing.TB, projectDir string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(projectDir, "guardpm.policy.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// ---- fixture catalog --------------------------------------------------------------

// Fixture describes one package under test/fixtures/packages.
type Fixture struct {
	Dir     string // directory name, which tests use to refer to it
	Name    string
	Version string
	Kind    string // "benign", "hostile" or "upgrade"
	Purpose string
	Scripts map[string]string
	Deps    map[string]string
	HasGyp  bool // ships a binding.gyp
}

// InstallScripts reports whether npm would mark it hasInstallScript: it has a
// preinstall, install or postinstall script. (A binding.gyp alone doesn't
// count, per the M1 finding.)
func (f Fixture) InstallScripts() bool {
	for _, ev := range []string{"preinstall", "install", "postinstall"} {
		if f.Scripts[ev] != "" {
			return true
		}
	}
	return false
}

func (f Fixture) tarballDeps() []string {
	var out []string
	for _, spec := range f.Deps {
		if rest, ok := strings.CutPrefix(spec, "file:__TARBALLS__/"); ok {
			out = append(out, strings.TrimSuffix(rest, ".tgz"))
		}
	}
	sort.Strings(out)
	return out
}

// Fixtures lists every fixture package, sorted by directory name.
func Fixtures(t testing.TB) []Fixture {
	t.Helper()
	root := filepath.Join(fixturesDir(), "packages")
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("harness: %v", err)
	}
	var out []Fixture
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, e.Name(), "package.json"))
		if err != nil {
			t.Fatalf("harness: fixture %s: %v", e.Name(), err)
		}
		var m struct {
			Name         string            `json:"name"`
			Version      string            `json:"version"`
			Scripts      map[string]string `json:"scripts"`
			Dependencies map[string]string `json:"dependencies"`
			Fixture      struct {
				Kind    string `json:"kind"`
				Purpose string `json:"purpose"`
			} `json:"guardpmFixture"`
		}
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatalf("harness: fixture %s: %v", e.Name(), err)
		}
		_, gypErr := os.Stat(filepath.Join(root, e.Name(), "binding.gyp"))
		out = append(out, Fixture{
			Dir: e.Name(), Name: m.Name, Version: m.Version,
			Kind: m.Fixture.Kind, Purpose: m.Fixture.Purpose,
			Scripts: m.Scripts, Deps: m.Dependencies, HasGyp: gypErr == nil,
		})
	}
	return out
}

// ---- files ---------------------------------------------------------------------------

func fixturesDir() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "fixtures")
}

// ProbeScript is the path of the shared probe.js.
func ProbeScript() string { return filepath.Join(fixturesDir(), "probe.js") }

// WriteProbeConfig writes probe-config.json into dir.
func WriteProbeConfig(dir string, cfg Config) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "probe-config.json"), append(data, '\n'), 0o644)
}

// copyTree copies a folder, keeping each file's permission bits (so a
// fixture's executable install.sh stays executable).
func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		return copyFile(p, target)
	})
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
