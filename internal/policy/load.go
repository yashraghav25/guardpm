package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// ValidationError lists every problem in a policy file, each starting with
// the path of the offending field (e.g. "packages.esbuild.permissions.env[0]").
type ValidationError struct {
	Problems []string
}

func (e *ValidationError) Error() string {
	return FileName + " is invalid:\n  - " + strings.Join(e.Problems, "\n  - ")
}

// Load parses and validates a policy file.
func Load(data []byte) (*Policy, error) {
	v := &validator{}
	p := v.policy(data)
	if len(v.problems) == 0 {
		v.check(p)
	}
	if len(v.problems) > 0 {
		sort.Strings(v.problems)
		return nil, &ValidationError{Problems: v.problems}
	}
	return p, nil
}

// Validate checks a policy built in memory (e.g. after operations), with the
// same rules Load applies to a file.
func (p *Policy) Validate() error {
	v := &validator{}
	v.check(p)
	if len(v.problems) > 0 {
		sort.Strings(v.problems)
		return &ValidationError{Problems: v.problems}
	}
	return nil
}

type validator struct {
	problems []string
}

func (v *validator) addf(path, format string, a ...any) {
	v.problems = append(v.problems, path+": "+fmt.Sprintf(format, a...))
}

// object decodes a JSON object at path into raw fields, reporting unknown
// keys (with a "did you mean" for case or near-miss typos) and missing
// required ones. It returns nil if path isn't an object.
func (v *validator) object(path string, data []byte, required []string, optional ...string) map[string]json.RawMessage {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil || m == nil || !bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		v.addf(path, "must be an object")
		return nil
	}
	known := append(append([]string{}, required...), optional...)
	for key := range m {
		if !contains(known, key) {
			if hint := closest(key, known); hint != "" {
				v.addf(join(path, key), "unknown field (did you mean %q?)", hint)
			} else {
				v.addf(join(path, key), "unknown field (allowed: %s)", strings.Join(known, ", "))
			}
		}
	}
	for _, key := range required {
		if _, ok := m[key]; !ok {
			v.addf(join(path, key), "missing")
		}
	}
	return m
}

// mapOf decodes a JSON object whose keys are data (package names), not field
// names, so no key is "unknown". It returns nil if path isn't an object.
func (v *validator) mapOf(path string, data []byte) map[string]json.RawMessage {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil || m == nil {
		v.addf(path, "must be an object")
		return nil
	}
	return m
}

func (v *validator) decode(path string, raw json.RawMessage, into any, want string) bool {
	if raw == nil {
		return false
	}
	if err := json.Unmarshal(raw, into); err != nil || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		v.addf(path, "must be %s", want)
		return false
	}
	return true
}

func (v *validator) policy(data []byte) *Policy {
	top := v.object("(top level)", data, []string{"packages", "schemaVersion"})
	if top == nil {
		return nil
	}
	var schema int
	if v.decode("schemaVersion", top["schemaVersion"], &schema, "a number") && schema != SchemaVersion {
		v.addf("schemaVersion", "is %d; this guardpm understands schema %d", schema, SchemaVersion)
	}
	p := New()
	if top["packages"] == nil {
		return p // already reported as missing
	}
	pkgs := v.mapOf("packages", top["packages"])
	names := make([]string, 0, len(pkgs))
	for name := range pkgs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		path := "packages." + name
		fields := v.object(path, pkgs[name], []string{"pins", "permissions"}, "note")
		if fields == nil {
			continue
		}
		e := &Entry{}
		v.decode(path+".note", fields["note"], &e.Note, "a string")

		var pins []json.RawMessage
		if v.decode(path+".pins", fields["pins"], &pins, "a list") {
			for i, raw := range pins {
				pp := fmt.Sprintf("%s.pins[%d]", path, i)
				pf := v.object(pp, raw, []string{"version", "integrity"})
				if pf == nil {
					continue
				}
				var pin Pin
				v.decode(pp+".version", pf["version"], &pin.Version, "a string")
				v.decode(pp+".integrity", pf["integrity"], &pin.Integrity, "a string")
				e.Pins = append(e.Pins, pin)
			}
		}

		var perm map[string]json.RawMessage
		if fields["permissions"] != nil { // a missing one is already reported
			perm = v.object(path+".permissions", fields["permissions"], nil, "network", "buildTools", "env", "execOwnFiles", "execDependencies", "programs")
		}
		if perm != nil {
			v.decode(path+".permissions.network", perm["network"], &e.Permissions.Network, "a list of hostnames")
			v.decode(path+".permissions.buildTools", perm["buildTools"], &e.Permissions.BuildTools, "true or false")
			v.decode(path+".permissions.env", perm["env"], &e.Permissions.Env, "a list of variable names")
			v.decode(path+".permissions.execOwnFiles", perm["execOwnFiles"], &e.Permissions.ExecOwnFiles, "true or false")
			v.decode(path+".permissions.execDependencies", perm["execDependencies"], &e.Permissions.ExecDeps, "true or false")
			v.decode(path+".permissions.programs", perm["programs"], &e.Permissions.Programs, "a list of program names")
		}
		p.Packages[name] = e
	}
	return p
}

// check applies the semantic rules, to a loaded or an in-memory policy.
func (v *validator) check(p *Policy) {
	if p == nil {
		return
	}
	for name, e := range p.Packages {
		path := "packages." + name
		if err := ValidPackageName(name); err != nil {
			v.addf(path, "%v", err)
		}
		if e == nil {
			v.addf(path, "is empty")
			continue
		}
		if len(e.Pins) == 0 {
			v.addf(path+".pins", "must list at least one approved version (an entry without pins grants nothing to anything installed)")
		}
		seen := map[Pin]bool{}
		for i, pin := range e.Pins {
			pp := fmt.Sprintf("%s.pins[%d]", path, i)
			if pin.Version == "" {
				v.addf(pp+".version", "is empty")
			}
			if err := validIntegrity(pin.Integrity); err != nil {
				v.addf(pp+".integrity", "%v", err)
			}
			if seen[pin] {
				v.addf(pp, "duplicates an earlier pin (%s)", pin.Version)
			}
			seen[pin] = true
		}
		for i, h := range e.Permissions.Network {
			if err := ValidHost(h); err != nil {
				v.addf(fmt.Sprintf("%s.permissions.network[%d]", path, i), "%v", err)
			}
		}
		for i, name := range e.Permissions.Env {
			if err := ValidEnvName(name); err != nil {
				v.addf(fmt.Sprintf("%s.permissions.env[%d]", path, i), "%v", err)
			}
		}
		for i, name := range e.Permissions.Programs {
			if err := ValidProgram(name); err != nil {
				v.addf(fmt.Sprintf("%s.permissions.programs[%d]", path, i), "%v", err)
			}
		}
	}
}

func join(path, key string) string {
	if path == "(top level)" {
		return key
	}
	return path + "." + key
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Closest suggests one of known for a mistyped s (a field, a package name):
// the same letters ignoring case, or at most two edits away. "" if none.
func Closest(s string, known []string) string { return closest(s, known) }

// closest suggests a known field for a mistyped key: same letters ignoring
// case, or at most two edits away.
func closest(key string, known []string) string {
	best, bestDist := "", 3
	for _, k := range known {
		if strings.EqualFold(k, key) {
			return k
		}
		if d := editDistance(strings.ToLower(key), strings.ToLower(k)); d < bestDist {
			best, bestDist = k, d
		}
	}
	return best
}

func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}
