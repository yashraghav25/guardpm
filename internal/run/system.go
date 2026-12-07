package run

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/yashraghav25/guardpm/internal/doctor"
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
