// Package landlock restricts what a sandboxed script may execute and write,
// with the Linux Landlock LSM (spec D7, milestone M17). guardpm's hidden
// `__exec` helper calls Restrict inside the inner sandbox, then replaces
// itself with the script's shell, which inherits the restriction; so do
// all its children. It can only ever be narrowed further, never lifted.
//
// This is security-critical syscall code (the M17 review focus). It follows
// the M2 spike (spike/sandbox-probes/landlock.go), rewritten with tests.
package landlock

import "errors"

// Rules say what may be executed and written. Each path is a file or a
// directory (meaning everything beneath it). Reads aren't restricted: the
// sandbox's mounts already decide what's visible.
type Rules struct {
	Exec  []string
	Write []string
}

// Applied reports what Restrict enforced.
type Applied struct {
	ABI int
	// Writes: write rules are enforced. They need ABI 2 or later: under
	// ABI 1 Landlock refuses every rename or link between directories once
	// writes are restricted, which would break ordinary scripts, so writes
	// are then left to the sandbox's mounts alone (doctor warns).
	Writes bool
}

// ErrNoRules: an empty execute list would deny every program, including
// the script's own shell. guardpm never asks for that; it's a bug.
var ErrNoRules = errors.New("landlock: no executable is allowed")

// MinWriteABI is the first Landlock ABI with LANDLOCK_ACCESS_FS_REFER.
const MinWriteABI = 2
