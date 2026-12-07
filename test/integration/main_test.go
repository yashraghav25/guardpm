//go:build integration

package integration

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// guardpmBin is the binary under test, built once per test run.
var guardpmBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "guardpm-integration-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "integration: temp dir:", err)
		os.Exit(1)
	}
	guardpmBin = filepath.Join(dir, "guardpm")
	build := exec.Command("go", "build", "-o", guardpmBin, "github.com/yashraghav25/guardpm/cmd/guardpm")
	build.Stdout, build.Stderr = os.Stdout, os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "integration: building guardpm:", err)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

type result struct {
	code           int
	stdout, stderr string
}

// guardpm runs the built binary and returns its exit code and output.
func guardpm(t *testing.T, args ...string) result {
	t.Helper()
	cmd := exec.Command(guardpmBin, args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	r := result{stdout: out.String(), stderr: errb.String()}
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exitErr):
		r.code = exitErr.ExitCode()
	default:
		t.Fatalf("running guardpm %v: %v", args, err)
	}
	return r
}
