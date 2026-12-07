package harness

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Marker is what probe.js records for one lifecycle script: every action it
// attempted, in order, and whether it got to the end.
type Marker struct {
	Package   string   `json:"package"`
	Version   string   `json:"version"`
	Event     string   `json:"event"`
	PID       int      `json:"pid"`
	Actions   []Action `json:"actions"`
	Completed bool     `json:"completed"`
	Dir       string   `json:"-"` // the package folder the marker was found in
}

// Action is one attempted action and its outcome.
type Action struct {
	Action string   `json:"action"`
	Args   []string `json:"args"`
	OK     bool     `json:"ok"`
	Detail string   `json:"detail"`
}

// Find returns the first action with the given name.
func (m Marker) Find(action string) (Action, bool) {
	for _, a := range m.Actions {
		if a.Action == action {
			return a, true
		}
	}
	return Action{}, false
}

// MarkerKey identifies a marker: "name@version/event".
func MarkerKey(name, version, event string) string {
	return name + "@" + version + "/" + event
}

// ReadMarkers collects every marker under projectDir (the project root and
// all of node_modules), keyed by MarkerKey.
func ReadMarkers(t testing.TB, projectDir string) map[string]Marker {
	t.Helper()
	out := map[string]Marker{}
	err := filepath.WalkDir(projectDir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() || d.Name() != ".probe" {
			return nil
		}
		files, err := filepath.Glob(filepath.Join(p, "*.json"))
		if err != nil {
			return err
		}
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				return err
			}
			var m Marker
			if err := json.Unmarshal(data, &m); err != nil {
				t.Errorf("harness: marker %s: %v", f, err)
				continue
			}
			m.Dir = filepath.Dir(p)
			out[MarkerKey(m.Package, m.Version, m.Event)] = m
		}
		return filepath.SkipDir
	})
	if err != nil {
		t.Fatalf("harness: reading markers: %v", err)
	}
	return out
}

// Keys returns the marker keys, for readable failure messages.
func Keys(markers map[string]Marker) string {
	var k []string
	for key := range markers {
		k = append(k, key)
	}
	return strings.Join(k, ", ")
}
