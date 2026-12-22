// Package decide is guardpm's decision engine (spec D5, milestone M10).
//
// Decide joins the lockfile inventory with the policy and gives every
// scripted package a status and the permissions its scripts will run with.
// Apply turns the outcome of a run into policy changes. Both are pure
// functions: no files, no processes.
//
// The rule everything here protects: automatic changes never grant a
// permission. A changed package runs under the permissions approved for its
// name; a new one runs with none. Only `guardpm approve` grants (M16).
package decide

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/yashraghav25/guardpm/internal/lockfile"
	"github.com/yashraghav25/guardpm/internal/policy"
)

// Status of a scripted package for a run (spec D5, D16).
type Status string

const (
	// Approved: this exact {version, integrity} is pinned.
	Approved Status = "approved"
	// Changed: the name is approved, but not this {version, integrity}. It
	// runs under the name's existing permissions, so a hijacked upgrade that
	// wants more is blocked (benchmark A9/A10).
	Changed Status = "changed"
	// New: the name isn't in the policy. It runs with no permissions.
	New Status = "new"
	// DeniedByNPM: the project's allowScripts denies it; it never runs.
	DeniedByNPM Status = "denied-by-npm-policy"
)

// Decision is the verdict for one installed, scripted package.
type Decision struct {
	Package lockfile.Package
	Status  Status
	// Permissions its scripts run with: the policy entry's for Approved and
	// Changed; none for New and DeniedByNPM.
	Permissions policy.Permissions
	// ApprovedPins are the name's pins in the policy (what a Changed package
	// changed from).
	ApprovedPins []policy.Pin
	// SameVersionNewContents: Changed although this version IS approved, with
	// a different integrity. A re-published or tampered tarball deserves a
	// louder note than an ordinary upgrade (spec D5).
	SameVersionNewContents bool
	// Unpinnable: the lockfile has no integrity for it, so it can never be
	// pinned and stays New/Changed on every run.
	Unpinnable bool
}

// Runs reports whether guardpm runs this package's scripts.
func (d Decision) Runs() bool { return d.Status != DeniedByNPM }

// Pin is the {version, integrity} this decision would pin.
func (d Decision) Pin() policy.Pin {
	return policy.Pin{Version: d.Package.Version, Integrity: d.Package.Integrity}
}

// Plan is every decision for a run, plus what the outer sandbox needs.
type Plan struct {
	Decisions []Decision // scripted packages, sorted by install path
	// Outer is the union of the permissions of every package that runs: the
	// sandbox running npm itself needs all of them (spec D3, D6, D8, D9).
	Outer policy.Permissions
}

// Decide gives every scripted package in inv its status under pol.
func Decide(inv lockfile.Inventory, pol *policy.Policy) Plan {
	var plan Plan
	for _, pkg := range inv.Scripted() {
		d := Decision{Package: pkg, Unpinnable: pkg.Integrity == ""}
		entry, known := pol.Packages[pkg.Name]
		switch {
		case pkg.DeniedByNPM:
			d.Status = DeniedByNPM
		case !known:
			d.Status = New
		case !d.Unpinnable && entry.Pinned(d.Pin()):
			d.Status = Approved
		default:
			d.Status = Changed
		}
		if known && d.Status != DeniedByNPM {
			d.Permissions = clonePermissions(entry.Permissions)
			d.ApprovedPins = slices.Clone(entry.Pins)
			if d.Status == Changed && !d.Unpinnable { // without an integrity there's nothing to compare
				for _, pin := range entry.Pins {
					if pin.Version == pkg.Version && pin.Integrity != pkg.Integrity {
						d.SameVersionNewContents = true
					}
				}
			}
		}
		plan.Decisions = append(plan.Decisions, d)
	}
	sort.Slice(plan.Decisions, func(i, j int) bool { return plan.Decisions[i].Package.Path < plan.Decisions[j].Package.Path })
	plan.Outer = union(plan.Decisions)
	return plan
}

func union(ds []Decision) policy.Permissions {
	var u policy.Permissions
	for _, d := range ds {
		if !d.Runs() {
			continue
		}
		u.Network = append(u.Network, d.Permissions.Network...)
		u.Env = append(u.Env, d.Permissions.Env...)
		u.BuildTools = u.BuildTools || d.Permissions.BuildTools
		u.ExecOwnFiles = u.ExecOwnFiles || d.Permissions.ExecOwnFiles
		u.ExecDeps = u.ExecDeps || d.Permissions.ExecDeps
		u.Programs = append(u.Programs, d.Permissions.Programs...)
	}
	u.Network = sortedUnique(u.Network)
	u.Env = sortedUnique(u.Env)
	u.Programs = sortedUnique(u.Programs)
	return u
}

func clonePermissions(p policy.Permissions) policy.Permissions {
	p.Network = slices.Clone(p.Network)
	p.Env = slices.Clone(p.Env)
	p.Programs = slices.Clone(p.Programs)
	return p
}

func sortedUnique(s []string) []string {
	s = slices.Clone(s)
	sort.Strings(s)
	return slices.Compact(s)
}

// FormatPermissions renders permissions for people: "none", or e.g.
// "network: github.com, x.org; buildTools; env: A; execOwnFiles".
func FormatPermissions(p policy.Permissions) string {
	var parts []string
	if len(p.Network) > 0 {
		parts = append(parts, "network: "+strings.Join(p.Network, ", "))
	}
	if p.BuildTools {
		parts = append(parts, "buildTools")
	}
	if len(p.Env) > 0 {
		parts = append(parts, "env: "+strings.Join(p.Env, ", "))
	}
	if p.ExecOwnFiles {
		parts = append(parts, "execOwnFiles")
	}
	if p.ExecDeps {
		parts = append(parts, "execDependencies")
	}
	if len(p.Programs) > 0 {
		parts = append(parts, "programs: "+strings.Join(p.Programs, ", "))
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "; ")
}

// Describe is the status as people read it, e.g. "changed from 1.0.0".
func (d Decision) Describe() string {
	switch {
	case d.Status == Changed && d.SameVersionNewContents:
		return fmt.Sprintf("changed: %s with different contents", d.Package.Version)
	case d.Status == Changed:
		var versions []string
		for _, pin := range d.ApprovedPins {
			versions = append(versions, pin.Version)
		}
		return "changed from " + strings.Join(slices.Compact(versions), ", ")
	}
	return string(d.Status)
}
