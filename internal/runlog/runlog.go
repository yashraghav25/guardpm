// Package runlog is the shim's record of every script npm handed it (spec
// D11, milestone M14).
//
// guardpm creates an empty log in the run folder before the outer sandbox
// starts; the read-only run plan says where it is. The shim appends one JSON
// line per call. Up to 10 shims run at once (M1 S7), so every line is a
// single write to a file opened with O_APPEND, which Linux keeps whole. After
// the outer sandbox is gone, guardpm reads the log back and checks that
// every install script went through the shim.
//
// The log guards against accidental routing failures (say, an npm change
// that stops using script-shell somewhere), not against an attacker: a
// script that bypassed the shim runs in the outer sandbox and could write
// lines here too (spec D11).
package runlog

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// FileName is the log's name inside the run folder.
const FileName = "run.log"

// Action is what the shim did with a call (spec D7).
type Action string

const (
	Ran          Action = "ran"                  // ran in the package's inner sandbox
	DeferredRoot Action = "deferred-root"        // the project's own script, left for later (M24)
	DeniedByNPM  Action = "denied-by-npm-policy" // the project's allowScripts denies it (D16)
	Refused      Action = "refused"              // couldn't identify the package, or npm's view disagreed
	// OptionalFailed: an optional package's script exited non-zero on its
	// own, or an earlier one of its scripts did. npm ci would remove the
	// package and carry on, and so does guardpm (spec D17).
	OptionalFailed Action = "optional-failed"
)

// Entry is one call from npm.
type Entry struct {
	// Path is the package's install path relative to the project
	// ("node_modules/esbuild"); "" for the project itself. For a refusal
	// outside the project, the absolute folder.
	Path    string    `json:"path"`
	Name    string    `json:"name,omitempty"`
	Version string    `json:"version,omitempty"`
	Event   string    `json:"event"` // npm_lifecycle_event
	Action  Action    `json:"action"`
	Start   time.Time `json:"start"`
	// DurationMs and ExitCode are the script's, for Ran.
	DurationMs int64  `json:"durationMs"`
	ExitCode   int    `json:"exitCode"`
	TimedOut   bool   `json:"timedOut,omitempty"`
	Reason     string `json:"reason,omitempty"` // for Refused
	// TriedToExecute: programs a failed script couldn't run under its
	// permissions (spec D7), for the report.
	TriedToExecute []string `json:"triedToExecute,omitempty"`
	// Allow is, for each of TriedToExecute, the `guardpm approve` flag that
	// would allow it ("--exec-own", "--build-tools", "--allow-program
	// make"), or "" when no grant would (M25).
	Allow []string `json:"allow,omitempty"`
	// MayNeed are `guardpm approve` flags guessed for a script that failed
	// without showing what it was refused.
	MayNeed []string `json:"mayNeed,omitempty"`
	// SawNeed: MayNeed isn't a guess, the watcher saw the refusals.
	SawNeed bool `json:"sawNeed,omitempty"`
	// HomePath is where a script tried, and failed, to write in its home
	// folder, which is a read-only decoy ("~/.cache").
	HomePath string `json:"homePath,omitempty"`
	// Refused is what the watcher saw it try and fail to do, whatever its
	// output says: "run /usr/bin/curl", "write to ~/.bashrc".
	Refused []string `json:"refused,omitempty"`
}

// maxReason keeps every line short, so a single write carries it.
const maxReason = 512

// Create makes the empty log in runDir. It must not exist yet.
func Create(runDir string) (string, error) {
	path := filepath.Join(runDir, FileName)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	return path, f.Close()
}

// Append adds e to the log at path as one line, in one write. The log must
// already exist: the shim only ever writes to the one guardpm prepared.
func Append(path string, e Entry) error {
	if len(e.Reason) > maxReason {
		e.Reason = e.Reason[:maxReason] + "…"
	}
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return fmt.Errorf("opening the run log: %w", err)
	}
	n, err := f.Write(line)
	if err == nil && n != len(line) {
		err = io.ErrShortWrite
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("writing the run log: %w", err)
	}
	return nil
}

// Read loads every entry. Any line that isn't a well-formed entry is an
// error: a damaged log can't vouch for anything.
func Read(path string) ([]Entry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []Entry
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for n := 1; sc.Scan(); n++ {
		dec := json.NewDecoder(bytes.NewReader(sc.Bytes()))
		dec.DisallowUnknownFields()
		var e Entry
		if err := dec.Decode(&e); err != nil {
			return nil, fmt.Errorf("%s line %d: %w", path, n, err)
		}
		if dec.More() {
			return nil, fmt.Errorf("%s line %d: more than one entry", path, n)
		}
		if e.Event == "" || !e.Action.valid() {
			return nil, fmt.Errorf("%s line %d: incomplete entry", path, n)
		}
		out = append(out, e)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		return nil, errors.New(path + ": the last line is cut off")
	}
	return out, nil
}

// HasOptionalFailure reports whether the log already records an optional
// failure for the package at pkgPath. The shim asks while other shims may be
// appending, so lines that don't parse are skipped rather than fatal: this
// lookup can only make the shim skip a script, never run one.
func HasOptionalFailure(path, pkgPath string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("reading the run log: %w", err)
	}
	for _, line := range bytes.Split(data, []byte("\n")) {
		var e Entry
		if json.Unmarshal(line, &e) == nil && e.Path == pkgPath && e.Action == OptionalFailed {
			return true, nil
		}
	}
	return false, nil
}

func (a Action) valid() bool {
	switch a {
	case Ran, DeferredRoot, DeniedByNPM, Refused, OptionalFailed:
		return true
	}
	return false
}
