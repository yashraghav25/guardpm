package doctor

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
)

// Host is everything the checks need to know about the machine. Checks never
// touch the OS directly, so each diagnosis can be unit-tested against a fake
// host (including ones we can't easily reproduce, like CI run 1 in M3).
type Host interface {
	GOOS() string
	GOARCH() string
	KernelRelease() string
	Geteuid() int
	Getwd() (string, error)
	Getenv(key string) string
	ReadFile(path string) ([]byte, error)
	Exists(path string) bool
	LookPath(name string) (string, error)
	EvalSymlinks(path string) (string, error)
	// Run executes a program and returns its stdout and stderr. A non-nil
	// error means it failed to start, exited non-zero, or timed out.
	Run(name string, args ...string) (stdout, stderr string, err error)
	LandlockABI() (int, error)
}

// runTimeout bounds every program doctor starts, so a wedged bwrap or npm
// can't hang the command.
const runTimeout = 15 * time.Second

// NewHost returns the real machine.
func NewHost() Host { return realHost{} }

type realHost struct{}

func (realHost) GOOS() string                             { return runtime.GOOS }
func (realHost) GOARCH() string                           { return runtime.GOARCH }
func (realHost) Geteuid() int                             { return os.Geteuid() }
func (realHost) Getwd() (string, error)                   { return os.Getwd() }
func (realHost) Getenv(key string) string                 { return os.Getenv(key) }
func (realHost) ReadFile(path string) ([]byte, error)     { return os.ReadFile(path) }
func (realHost) LookPath(name string) (string, error)     { return exec.LookPath(name) }
func (realHost) EvalSymlinks(path string) (string, error) { return filepath.EvalSymlinks(path) }

func (realHost) Exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func (realHost) Run(name string, args ...string) (string, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		err = ctx.Err()
	}
	return out.String(), errb.String(), err
}
