//go:build integration

package integration

import (
	"strings"
	"testing"
)

// These check the real binary's process-level contract: exit codes (spec D12)
// survive main(), and output goes to the right stream.

func TestBinaryVersion(t *testing.T) {
	r := guardpm(t, "version")
	if r.code != 0 {
		t.Fatalf("exit %d, stderr: %s", r.code, r.stderr)
	}
	if !strings.HasPrefix(r.stdout, "guardpm ") {
		t.Errorf("stdout = %q, want it to start with %q", r.stdout, "guardpm ")
	}
	// Built from a git checkout, so the toolchain embeds the commit.
	if !strings.Contains(r.stdout, "(commit ") {
		t.Errorf("stdout = %q, want the embedded commit", r.stdout)
	}
}

func TestBinaryUnknownCommandIsUsageError(t *testing.T) {
	r := guardpm(t, "frobnicate")
	if r.code != 2 {
		t.Errorf("exit %d, want 2", r.code)
	}
	if r.stdout != "" {
		t.Errorf("stdout = %q, want empty", r.stdout)
	}
	if !strings.Contains(r.stderr, "unknown command") {
		t.Errorf("stderr = %q, want an unknown-command message", r.stderr)
	}
}
