package run

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/yashraghav25/guardpm/internal/doctor"
	"github.com/yashraghav25/guardpm/internal/policy"
	"github.com/yashraghav25/guardpm/internal/sandbox"
)

// outerTimeout bounds the whole `npm rebuild`. Each script also has its own
// limit, enforced by the shim (spec D7; --script-timeout arrives in M25).
const outerTimeout = 2 * time.Hour

// System wires a run to the real machine, for the project in dir.
func System(dir string) Env {
	e := Env{
		FS:         func() fs.FS { return os.DirFS(dir) },
		Lstat:      func(name string) (fs.FileInfo, error) { return os.Lstat(filepath.Join(dir, name)) },
		Doctor:     func() doctor.Report { return doctor.Check(doctor.NewHost()) },
		Npm:        npmRunner(dir),
		Environ:    os.Environ(),
		ProjectDir: dir,
		Outer:      runOuter,
		WritePolicy: func(p *policy.Policy) error {
			return policy.WriteFile(dir, p)
		},
		RemovePackage: func(installPath string) error { return removePackage(dir, installPath) },
	}
	// doctor has already checked bwrap; with an old one the inner sandboxes
	// run without --disable-userns and doctor says so (spec D18, U2).
	if bwrap, err := exec.LookPath("bwrap"); err == nil {
		if v, err := sandbox.BwrapVersion(bwrap); err == nil {
			e.Hardening = v.AtLeast(sandbox.MinHardening)
		}
	}
	if self, err := os.Executable(); err == nil {
		if real, err := filepath.EvalSymlinks(self); err == nil {
			e.Self = real
		}
	}
	// doctor has already checked node; if it's missing, the sandbox refuses
	// the empty path with a clear error.
	if node, err := exec.LookPath("node"); err == nil {
		if real, err := filepath.EvalSymlinks(node); err == nil {
			e.NodeDir = filepath.Dir(real)
			_, err := os.Stat(filepath.Join(filepath.Dir(e.NodeDir), "include", "node", "node.h"))
			e.NodeHeaders = err == nil
		}
	}
	return e
}

// removePackage deletes the package installed at installPath (relative to
// the project, from the lockfile) and the links in the node_modules/.bin
// folder beside it that point into it, as npm ci does when an optional
// package's script fails (spec D17).
func removePackage(project, installPath string) error {
	if !strings.HasPrefix(installPath, "node_modules/") || path.Clean(installPath) != installPath ||
		strings.Contains("/"+installPath+"/", "/../") || strings.HasSuffix(installPath, "/node_modules") {
		return fmt.Errorf("refusing to remove %q: not a package's install path", installPath)
	}
	pkgDir := filepath.Join(project, filepath.FromSlash(installPath))
	// The node_modules folder holding it: node_modules/x, or
	// node_modules/@scope/x.
	nm := filepath.Dir(pkgDir)
	if strings.HasPrefix(filepath.Base(nm), "@") {
		nm = filepath.Dir(nm)
	}
	bin := filepath.Join(nm, ".bin")
	links, _ := os.ReadDir(bin)
	for _, l := range links {
		link := filepath.Join(bin, l.Name())
		target, err := os.Readlink(link)
		if err != nil {
			continue
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(bin, target)
		}
		if target == pkgDir || strings.HasPrefix(target, pkgDir+string(filepath.Separator)) {
			if err := os.Remove(link); err != nil {
				return err
			}
		}
	}
	return os.RemoveAll(pkgDir)
}

func runOuter(o sandbox.Outer, stdout, stderr io.Writer) (sandbox.Result, error) {
	bwrap, err := exec.LookPath("bwrap")
	if err != nil {
		return sandbox.Result{}, errors.New("bubblewrap (bwrap) isn't installed")
	}
	args, err := o.Args()
	if err != nil {
		return sandbox.Result{}, err
	}
	return sandbox.Run(bwrap, args, outerTimeout, stdout, stderr)
}

// npmRunner runs npm in dir, streaming its output.
func npmRunner(dir string) func(args, env []string, stdout, stderr io.Writer) (int, error) {
	return func(args, env []string, stdout, stderr io.Writer) (int, error) {
		npm, err := exec.LookPath("npm")
		if err != nil {
			return 0, errNoNpm
		}
		cmd := exec.Command(npm, args...)
		cmd.Dir, cmd.Env = dir, env
		cmd.Stdin = nil // never prompt
		cmd.Stdout, cmd.Stderr = stdout, stderr
		err = cmd.Run()
		var exitErr *exec.ExitError
		switch {
		case err == nil:
			return 0, nil
		case errors.As(err, &exitErr):
			return exitErr.ExitCode(), nil
		default:
			return 0, err
		}
	}
}
