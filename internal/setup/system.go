package setup

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const runTimeout = 30 * time.Second

// NewSystem returns the real machine.
func NewSystem() System { return realSystem{} }

type realSystem struct{}

func (realSystem) GOOS() string                             { return runtime.GOOS }
func (realSystem) Geteuid() int                             { return os.Geteuid() }
func (realSystem) Executable() (string, error)              { return os.Executable() }
func (realSystem) ReadFile(path string) ([]byte, error)     { return os.ReadFile(path) }
func (realSystem) Lstat(path string) (fs.FileInfo, error)   { return os.Lstat(path) }
func (realSystem) LookPath(name string) (string, error)     { return exec.LookPath(name) }
func (realSystem) EvalSymlinks(path string) (string, error) { return filepath.EvalSymlinks(path) }
func (realSystem) Remove(path string) error                 { return os.Remove(path) }

// WriteFileAtomic writes to a new, exclusively created temp file in the same
// folder, then renames it over path. rename replaces a symlink at path
// rather than following it, and readers never see a half-written file.
func (realSystem) WriteFileAtomic(path string, data []byte, perm fs.FileMode) error {
	dir, base := filepath.Split(path)
	tmp, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}

func (realSystem) Run(name, stdin string, args ...string) (string, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		err = ctx.Err()
	}
	return out.String(), errb.String(), err
}
