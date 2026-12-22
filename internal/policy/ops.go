package policy

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
)

// Installed is one installed, scripted package version, as the lockfile
// records it.
type Installed struct {
	Name string
	Pin  Pin
}

// Pinned reports whether this exact {version, integrity} is approved.
func (e *Entry) Pinned(pin Pin) bool { return slices.Contains(e.Pins, pin) }

// AddPin approves an installed version. A package not yet in the policy gets
// an entry with NO permissions: an automatic pin never grants anything
// (spec D5). It reports whether the policy changed.
func (p *Policy) AddPin(name string, pin Pin) bool {
	e, ok := p.Packages[name]
	if !ok {
		e = &Entry{}
		p.Packages[name] = e
	}
	if e.Pinned(pin) {
		return false
	}
	e.Pins = append(e.Pins, pin)
	sortPins(e.Pins)
	return true
}

// Prune removes pins for versions that are no longer installed, and entries
// left with no pins. Removing only ever narrows the policy (spec D5). It
// returns what was removed.
func (p *Policy) Prune(installed []Installed) []Installed {
	keep := map[Installed]bool{}
	for _, in := range installed {
		keep[in] = true
	}
	var removed []Installed
	for name, e := range p.Packages {
		kept := e.Pins[:0:0]
		for _, pin := range e.Pins {
			if keep[Installed{Name: name, Pin: pin}] {
				kept = append(kept, pin)
			} else {
				removed = append(removed, Installed{Name: name, Pin: pin})
			}
		}
		e.Pins = kept
		if len(kept) == 0 {
			delete(p.Packages, name)
		}
	}
	slices.SortFunc(removed, func(a, b Installed) int {
		if a.Name != b.Name {
			if a.Name < b.Name {
				return -1
			}
			return 1
		}
		return compareVersions(a.Pin.Version, b.Pin.Version)
	})
	return removed
}

// Grant adds permissions to a package (the only way permissions grow; it is
// what `guardpm approve` calls). Grants merge: hosts, variables and programs
// are added to the existing lists, and true flags stay true. It reports whether
// anything changed. The caller must also pin the installed versions, since an
// entry without pins is invalid.
func (p *Policy) Grant(name string, g Permissions) bool {
	e, ok := p.Packages[name]
	if !ok {
		e = &Entry{}
		p.Packages[name] = e
	}
	before := e.Permissions
	e.Permissions.Network = sortedUnique(append(slices.Clone(e.Permissions.Network), g.Network...))
	e.Permissions.Env = sortedUnique(append(slices.Clone(e.Permissions.Env), g.Env...))
	e.Permissions.BuildTools = e.Permissions.BuildTools || g.BuildTools
	e.Permissions.ExecOwnFiles = e.Permissions.ExecOwnFiles || g.ExecOwnFiles
	e.Permissions.ExecDeps = e.Permissions.ExecDeps || g.ExecDeps
	e.Permissions.Programs = sortedUnique(append(slices.Clone(e.Permissions.Programs), g.Programs...))
	return !ok || !samePermissions(before, e.Permissions)
}

// Widens lists the packages whose permissions in next go beyond those in
// base, sorted. guardpm checks this before writing a policy it changed on
// its own: automatic changes (pins, re-pins, pruning) never grant anything
// (spec D5); only Grant, called by `guardpm approve`, does.
func Widens(base, next *Policy) []string {
	var out []string
	for name, e := range next.Packages {
		var old Permissions
		if b, ok := base.Packages[name]; ok {
			old = b.Permissions
		}
		if !within(e.Permissions, old) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// within reports whether p grants nothing that limit doesn't.
func within(p, limit Permissions) bool {
	return (!p.BuildTools || limit.BuildTools) && (!p.ExecOwnFiles || limit.ExecOwnFiles) && (!p.ExecDeps || limit.ExecDeps) &&
		subset(p.Network, limit.Network) && subset(p.Env, limit.Env) && subset(p.Programs, limit.Programs)
}

func subset(a, b []string) bool {
	for _, s := range a {
		if !slices.Contains(b, s) {
			return false
		}
	}
	return true
}

func samePermissions(a, b Permissions) bool {
	return a.BuildTools == b.BuildTools && a.ExecOwnFiles == b.ExecOwnFiles && a.ExecDeps == b.ExecDeps &&
		slices.Equal(sortedUnique(a.Network), sortedUnique(b.Network)) &&
		slices.Equal(sortedUnique(a.Env), sortedUnique(b.Env)) &&
		slices.Equal(sortedUnique(a.Programs), sortedUnique(b.Programs))
}

// Clone returns a deep copy, e.g. to compare before and after a run
// (--frozen-policy).
func (p *Policy) Clone() *Policy {
	c := New()
	for name, e := range p.Packages {
		c.Packages[name] = &Entry{
			Pins: slices.Clone(e.Pins),
			Permissions: Permissions{
				Network: slices.Clone(e.Permissions.Network), Env: slices.Clone(e.Permissions.Env),
				BuildTools: e.Permissions.BuildTools, ExecOwnFiles: e.Permissions.ExecOwnFiles, ExecDeps: e.Permissions.ExecDeps,
				Programs: slices.Clone(e.Permissions.Programs),
			},
			Note: e.Note,
		}
	}
	return c
}

// ---- files ----------------------------------------------------------------------------

// ReadFile loads the policy in dir. A missing file is an empty policy
// (exists=false): every scripted package is then "new" (spec D5).
func ReadFile(dir string) (p *Policy, exists bool, err error) {
	data, err := os.ReadFile(filepath.Join(dir, FileName))
	if errors.Is(err, fs.ErrNotExist) {
		return New(), false, nil
	}
	if err != nil {
		return nil, false, err
	}
	p, err = Load(data)
	return p, true, err
}

// WriteFile saves p canonically in dir, atomically: a temp file in the same
// folder renamed over the old one, so a crash never leaves half a policy.
func WriteFile(dir string, p *Policy) error {
	data, err := Marshal(p)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+FileName+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, FileName))
}
