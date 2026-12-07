package run

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/yashraghav25/guardpm/internal/doctor"
)

// System wires a run to the real machine, for the project in dir.
func System(dir string) Env {
	return Env{
		FS:      func() fs.FS { return os.DirFS(dir) },
		Lstat:   func(name string) (fs.FileInfo, error) { return os.Lstat(filepath.Join(dir, name)) },
		Doctor:  func() doctor.Report { return doctor.Check(doctor.NewHost()) },
		Npm:     npmRunner(dir),
		Environ: os.Environ(),
	}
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
