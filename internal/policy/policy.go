// Package policy reads, validates and writes guardpm.policy.json: the
// committed record of which packages may run install scripts and with which
// permissions (spec D5).
//
// Two properties matter most, because the file is reviewed like code:
//   - strict: an unknown or mistyped field is an error that names its exact
//     path, never silently ignored (a typo in a permission must not pass);
//   - canonical: keys sorted, lists sorted and de-duplicated, two-space
//     indent, trailing newline, so loading and saving an unchanged policy
//     gives identical bytes and every change is a minimal diff.
package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// FileName is the policy file at the project root.
const FileName = "guardpm.policy.json"

// SchemaVersion is the only schema this guardpm reads and writes.
const SchemaVersion = 1

// Policy is the whole file.
type Policy struct {
	Packages map[string]*Entry // by package name; only packages with install scripts
}

// Entry is one package's approvals. Permissions belong to the name, not a
// version: that's what lets an upgrade run under the old permissions (D5).
type Entry struct {
	Pins        []Pin
	Permissions Permissions
	Note        string
}

// Pin is one approved, installed {version, integrity} of a package.
type Pin struct {
	Version   string
	Integrity string // copied from the lockfile; guardpm computes no hashes
}

// Permissions a package's install scripts get beyond deny-all.
type Permissions struct {
	Network      []string // allowed hostnames; empty = no network (D8)
	BuildTools   bool     // compilers and node-gyp may run (D7)
	Env          []string // extra environment variables passed through (D9)
	ExecOwnFiles bool     // files in its own folder may be executed (D7)
	ExecDeps     bool     // files of its own dependencies may be executed (D7)
	Programs     []string // system programs beyond the default list, by name (D7, M17c)
}

// New returns an empty policy.
func New() *Policy { return &Policy{Packages: map[string]*Entry{}} }

// ---- canonical JSON ------------------------------------------------------------------

// The JSON shapes, with fields in alphabetical order so the output's keys are
// sorted at every level (maps are sorted by encoding/json).
type filePolicy struct {
	Packages      map[string]fileEntry `json:"packages"`
	SchemaVersion int                  `json:"schemaVersion"`
}

type fileEntry struct {
	Note        string          `json:"note,omitempty"`
	Permissions filePermissions `json:"permissions"`
	Pins        []filePin       `json:"pins"`
}

// Every permission is always written, even when off, so a reviewer sees the
// complete grant for every package.
type filePermissions struct {
	BuildTools   bool     `json:"buildTools"`
	Env          []string `json:"env"`
	ExecDeps     bool     `json:"execDependencies"`
	ExecOwnFiles bool     `json:"execOwnFiles"`
	Network      []string `json:"network"`
	Programs     []string `json:"programs"`
}

type filePin struct {
	Integrity string `json:"integrity"`
	Version   string `json:"version"`
}

// Marshal returns the canonical bytes of p. It refuses an invalid policy, so
// guardpm never writes a file it would refuse to read.
func Marshal(p *Policy) ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	out := filePolicy{SchemaVersion: SchemaVersion, Packages: map[string]fileEntry{}}
	for name, e := range p.Packages {
		pins := slices.Clone(e.Pins)
		sortPins(pins)
		fe := fileEntry{
			Note: e.Note,
			Permissions: filePermissions{
				BuildTools:   e.Permissions.BuildTools,
				Env:          sortedUnique(e.Permissions.Env),
				ExecDeps:     e.Permissions.ExecDeps,
				ExecOwnFiles: e.Permissions.ExecOwnFiles,
				Network:      sortedUnique(e.Permissions.Network),
				Programs:     sortedUnique(e.Permissions.Programs),
			},
		}
		for _, pin := range pins {
			fe.Pins = append(fe.Pins, filePin{Integrity: pin.Integrity, Version: pin.Version})
		}
		out.Packages[name] = fe
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // keep "<", ">" and "&" readable in notes
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil { // Encode adds the trailing newline
		return nil, err
	}
	return buf.Bytes(), nil
}

func sortedUnique(in []string) []string {
	out := slices.Clone(in)
	sort.Strings(out)
	out = slices.Compact(out)
	if out == nil {
		out = []string{} // written as [], not null
	}
	return out
}

// sortPins orders pins by version (semver-aware), then integrity.
func sortPins(pins []Pin) {
	sort.SliceStable(pins, func(i, j int) bool {
		if c := compareVersions(pins[i].Version, pins[j].Version); c != 0 {
			return c < 0
		}
		return pins[i].Integrity < pins[j].Integrity
	})
}

// compareVersions orders "1.2.10" after "1.2.9" and a pre-release before its
// release. Anything that isn't plain semver falls back to string order.
func compareVersions(a, b string) int {
	coreA, preA, _ := strings.Cut(a, "-")
	coreB, preB, _ := strings.Cut(b, "-")
	pa, okA := numericParts(coreA)
	pb, okB := numericParts(coreB)
	if !okA || !okB {
		return strings.Compare(a, b)
	}
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case preA == preB:
		return 0
	case preA == "":
		return 1
	case preB == "":
		return -1
	}
	return strings.Compare(preA, preB)
}

func numericParts(core string) ([3]int, bool) {
	var out [3]int
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n := 0
		if p == "" {
			return out, false
		}
		for _, c := range p {
			if c < '0' || c > '9' {
				return out, false
			}
			n = n*10 + int(c-'0')
		}
		out[i] = n
	}
	return out, true
}

// Equal reports whether two policies would be written identically.
func Equal(a, b *Policy) bool {
	x, errA := Marshal(a)
	y, errB := Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(x, y)
}

// String is for debugging and test failures.
func (p *Policy) String() string {
	b, err := Marshal(p)
	if err != nil {
		return fmt.Sprintf("<invalid policy: %v>", err)
	}
	return string(b)
}
