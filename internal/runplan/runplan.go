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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
	ScriptTimeoutSeconds int `json:"scriptTimeoutSeconds"`
	// OutputDir is where the shim keeps the end of each package's script
	// output, for the report (M25). Empty: it keeps none.
	OutputDir string    `json:"outputDir,omitempty"`
	Packages  []Package `json:"packages"`
}

// OutputFile is where the shim keeps the output of the package installed
// at path ("" if the plan keeps none): one file per package, named by a
// hash, so any install path makes a short, safe name.
func (p *Plan) OutputFile(path string) string {
	if p.OutputDir == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(path))
	return filepath.Join(p.OutputDir, hex.EncodeToString(sum[:12])+".log")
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
	// Dependencies are the install paths of its own dependencies, from the
	// lockfile (its package.json is its script's to rewrite).
	Dependencies []string `json:"dependencies,omitempty"`
}

// Permissions it runs with. buildTools, execOwnFiles and programs are
// enforced with Landlock (M17, M17c); network and env from M19 and M20.
type Permissions struct {
	Network      []string `json:"network"`
	BuildTools   bool     `json:"buildTools"`
	Env          []string `json:"env"`
	ExecOwnFiles bool     `json:"execOwnFiles"`
	ExecDeps     bool     `json:"execDependencies"`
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

// OutputSegment is the most an output file holds before the shim moves it
// to OutputFile+".1" and starts afresh: the newest output, at least one
// segment's worth, is always in the two.
const OutputSegment = 64 << 10

// maxOutputLine keeps each reported line readable.
const maxOutputLine = 300

// OutputTail is the last n lines of the output kept at path (see
// OutputFile): its ".1" and itself, in that order. A progress bar's
// carriage returns keep only what was shown last on the line; lines are
// cut at maxOutputLine bytes. Nothing kept is nothing returned.
func OutputTail(path string, n int) []string {
	if path == "" || n <= 0 {
		return nil
	}
	var data []byte
	for _, p := range []string{path + ".1", path} {
		b, err := os.ReadFile(p)
		if err == nil {
			data = append(data, b...)
		}
	}
	var lines []string
	for _, line := range strings.Split(string(data), "\n") {
		if i := strings.LastIndex(strings.TrimRight(line, "\r"), "\r"); i >= 0 {
			line = line[i+1:]
		}
		line = strings.TrimRight(line, " \t\r")
		if len(line) > maxOutputLine {
			line = line[:maxOutputLine] + "…"
		}
		lines = append(lines, line)
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return nil
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}
