// Package runplan is the hand-off from guardpm on the host to the shim inside
// the outer sandbox (spec D3 phase 3, D7; milestone M13).
//
// Before the outer sandbox starts, guardpm writes plan.json into its run
// folder: every scripted package with its identity, status and permissions.
// The outer sandbox mounts that one file read-only, so nothing running
// inside can change what the shim checks against. The outer sandbox tells
// the shim where it is (sandbox.PlanEnv).
package runplan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// FileName is the plan's name inside the run folder.
const FileName = "plan.json"

// Plan is everything the shim needs to start one package's inner sandbox.
type Plan struct {
	ProjectDir string `json:"projectDir"` // absolute, same inside the outer sandbox
	NodeDir    string `json:"nodeDir"`    // folder holding node
	// RunLog is where the shim records every call (package runlog, M14).
	RunLog string `json:"runLog"`
	// Hardening: bubblewrap supports --disable-userns (spec D18, U2).
	Hardening bool `json:"hardening"`
	// ScriptTimeoutSeconds bounds each package's scripts (spec D7).
	ScriptTimeoutSeconds int       `json:"scriptTimeoutSeconds"`
	Packages             []Package `json:"packages"`
}

// Package is one scripted package, as the lockfile and policy describe it.
type Package struct {
	Path      string `json:"path"` // install path, e.g. "node_modules/a/node_modules/b"
	Name      string `json:"name"`
	Version   string `json:"version"`
	Integrity string `json:"integrity"`
	Optional  bool   `json:"optional"`
	// DeniedByNPM: the project's allowScripts denies it (spec D16).
	DeniedByNPM bool `json:"deniedByNpm"`
	// Status is decide's verdict: approved, changed, new.
	Status      string      `json:"status"`
	Permissions Permissions `json:"permissions"`
	// Socket is this package's own proxy socket in the run folder (spec D8,
	// M19), the only one its sandbox gets. Empty for a package that doesn't
	// run (denied by allowScripts).
	Socket string `json:"socket,omitempty"`
	// Home is this package's decoy home in the run folder, and DecoyEnv its
	// decoy tokens (spec D10, M21): fake values, generated for this run.
	Home     string            `json:"home,omitempty"`
	DecoyEnv map[string]string `json:"decoyEnv,omitempty"`
}

// Permissions it runs with. buildTools, execOwnFiles and programs are
// enforced with Landlock (M17, M17c); network and env from M19 and M20.
type Permissions struct {
	Network      []string `json:"network"`
	BuildTools   bool     `json:"buildTools"`
	Env          []string `json:"env"`
	ExecOwnFiles bool     `json:"execOwnFiles"`
	Programs     []string `json:"programs"`
}

// Lookup finds the package installed at path (relative to the project).
func (p *Plan) Lookup(path string) (Package, bool) {
	for _, pkg := range p.Packages {
		if pkg.Path == path {
			return pkg, true
		}
	}
	return Package{}, false
}

// Write saves the plan into runDir, owner-only.
func Write(runDir string, p *Plan) (string, error) {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return "", err
	}
	path := filepath.Join(runDir, FileName)
	return path, os.WriteFile(path, append(data, '\n'), 0o600)
}

// Read loads a plan written by Write.
func Read(path string) (*Plan, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p Plan
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if p.ProjectDir == "" || p.NodeDir == "" || p.RunLog == "" {
		return nil, fmt.Errorf("%s: incomplete plan", path)
	}
	return &p, nil
}
