package policy

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func golden(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func mustLoad(t *testing.T, data []byte) *Policy {
	t.Helper()
	p, err := Load(data)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return p
}

func mustMarshal(t *testing.T, p *Policy) string {
	t.Helper()
	b, err := Marshal(p)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	return string(b)
}

const (
	intA = "sha512-q5/OWjLzQXv0Pt+gK8TYOHfB6xSdVpFZ6bUW0vJbR8ZNQyrqXOh8yyjXkoMtt7a2+pwsFhRyHKlj0LYq7xZf8w=="
	intB = "sha512-BXq5mqc8ltbaN34cDqWuYKyNhX8D/Z0J1xdtdQ8UcIIIyJyz+ZMKUt58tF3SrZ85jcfN/PZYhjR5uDQAYNVbuw=="
)

// ---- canonical form -------------------------------------------------------------------

func TestCanonicalRoundTripIsByteIdentical(t *testing.T) {
	want := golden(t, "canonical.json")
	if got := mustMarshal(t, mustLoad(t, want)); got != string(want) {
		t.Errorf("load+save changed the file.\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestMessyFileNormalizesToCanonical(t *testing.T) {
	got := mustMarshal(t, mustLoad(t, golden(t, "messy.json")))
	if want := string(golden(t, "canonical.json")); got != want {
		t.Errorf("normalized output differs.\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestEmptyPolicy(t *testing.T) {
	got := mustMarshal(t, New())
	want := "{\n  \"packages\": {},\n  \"schemaVersion\": 1\n}\n"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if _, err := Load([]byte(want)); err != nil {
		t.Errorf("an empty policy must load: %v", err)
	}
}

// ---- strict validation ------------------------------------------------------------------

func entry(perms string) string {
	return `{"schemaVersion":1,"packages":{"x":{"pins":[{"version":"1.0.0","integrity":"` + intA + `"}],"permissions":` + perms + `}}}`
}

func TestValidationErrors(t *testing.T) {
	tests := []struct {
		name string
		json string
		want []string // substrings that must appear among the problems
	}{
		{"not JSON", `{`, []string{"(top level): must be an object"}},
		{"array at top", `[]`, []string{"(top level): must be an object"}},
		{"misspelled top-level field", `{"schemaVersion":1,"packges":{}}`,
			[]string{`packges: unknown field (did you mean "packages"?)`, "packages: missing"}},
		{"missing schemaVersion", `{"packages":{}}`, []string{"schemaVersion: missing"}},
		{"future schema", `{"schemaVersion":2,"packages":{}}`, []string{"schemaVersion: is 2; this guardpm understands schema 1"}},
		{"schemaVersion as text", `{"schemaVersion":"1","packages":{}}`, []string{"schemaVersion: must be a number"}},
		{"packages not an object", `{"schemaVersion":1,"packages":[]}`, []string{"packages: must be an object"}},
		{"misspelled entry field", `{"schemaVersion":1,"packages":{"x":{"pins":[{"version":"1.0.0","integrity":"` + intA + `"}],"permission":{}}}}`,
			[]string{`packages.x.permission: unknown field (did you mean "permissions"?)`, "packages.x.permissions: missing"}},
		{"wrong case in a permission", entry(`{"buildtools":true}`),
			[]string{`packages.x.permissions.buildtools: unknown field (did you mean "buildTools"?)`}},
		{"typo in a permission", entry(`{"netwrok":["github.com"]}`),
			[]string{`packages.x.permissions.netwrok: unknown field (did you mean "network"?)`}},
		{"invented permission", entry(`{"sudo":true}`),
			[]string{"packages.x.permissions.sudo: unknown field (allowed: network, buildTools, env, execOwnFiles, execDependencies, programs)"}},
		{"flag as text", entry(`{"buildTools":"yes"}`), []string{"packages.x.permissions.buildTools: must be true or false"}},
		{"hosts as one string", entry(`{"network":"github.com"}`), []string{"packages.x.permissions.network: must be a list of hostnames"}},
		{"hosts null", entry(`{"network":null}`), []string{"packages.x.permissions.network: must be a list of hostnames"}},
		{"no pins", `{"schemaVersion":1,"packages":{"x":{"pins":[],"permissions":{}}}}`, []string{"packages.x.pins: must list at least one approved version"}},
		{"pin without integrity", `{"schemaVersion":1,"packages":{"x":{"pins":[{"version":"1.0.0"}],"permissions":{}}}}`,
			[]string{"packages.x.pins[0].integrity: missing"}},
		{"unknown field in a pin", `{"schemaVersion":1,"packages":{"x":{"pins":[{"version":"1.0.0","integrity":"` + intA + `","sha":"x"}],"permissions":{}}}}`,
			[]string{"packages.x.pins[0].sha: unknown field"}},
		{"bad integrity", `{"schemaVersion":1,"packages":{"x":{"pins":[{"version":"1.0.0","integrity":"md5-abc"}],"permissions":{}}}}`,
			[]string{"packages.x.pins[0].integrity:", "isn't a lockfile integrity value"}},
		{"duplicate pin", `{"schemaVersion":1,"packages":{"x":{"pins":[{"version":"1.0.0","integrity":"` + intA + `"},{"version":"1.0.0","integrity":"` + intA + `"}],"permissions":{}}}}`,
			[]string{"packages.x.pins[1]: duplicates an earlier pin"}},
		{"invalid package name", `{"schemaVersion":1,"packages":{"Bad Name":{"pins":[{"version":"1.0.0","integrity":"` + intA + `"}],"permissions":{}}}}`,
			[]string{`packages.Bad Name: "Bad Name" isn't a valid npm package name`}},
		{"note as a number", `{"schemaVersion":1,"packages":{"x":{"pins":[{"version":"1.0.0","integrity":"` + intA + `"}],"permissions":{},"note":7}}}`,
			[]string{"packages.x.note: must be a string"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load([]byte(tt.json))
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("err = %v, want a ValidationError", err)
			}
			all := strings.Join(ve.Problems, "\n")
			for _, w := range tt.want {
				if !strings.Contains(all, w) {
					t.Errorf("problems don't contain %q:\n%s", w, all)
				}
			}
		})
	}
}

func TestEachProblemIsReportedOnce(t *testing.T) {
	for name, doc := range map[string]string{
		"missing permissions": `{"schemaVersion":1,"packages":{"x":{"pins":[{"version":"1.0.0","integrity":"` + intA + `"}]}}}`,
		"missing packages":    `{"schemaVersion":1}`,
	} {
		_, err := Load([]byte(doc))
		var ve *ValidationError
		if !errors.As(err, &ve) || len(ve.Problems) != 1 {
			t.Errorf("%s: got %v; want exactly one problem", name, err)
		}
	}
}

func TestEveryProblemIsReportedAtOnce(t *testing.T) {
	_, err := Load([]byte(entry(`{"buildtools":true,"network":["GitHub.com","*.example.com"],"env":["NPM_TOKEN"]}`)))
	var ve *ValidationError
	if !errors.As(err, &ve) || len(ve.Problems) != 1 {
		// Structural errors stop before semantic checks; fix them first.
		t.Fatalf("got %v; want only the structural problem first", err)
	}
	_, err = Load([]byte(entry(`{"network":["GitHub.com","*.example.com"],"env":["NPM_TOKEN","LD_PRELOAD"]}`)))
	if !errors.As(err, &ve) || len(ve.Problems) != 4 {
		t.Errorf("got %v; want all 4 semantic problems together", err)
	}
}

func TestValidHost(t *testing.T) {
	for _, ok := range []string{"github.com", "objects.githubusercontent.com", "registry.npmjs.org", "localhost", "a-b.c-d.example", "downloads.guardpm.test", "1password.com", "x.0x1.example"} {
		if err := ValidHost(ok); err != nil {
			t.Errorf("ValidHost(%q) = %v, want ok", ok, err)
		}
	}
	for bad, why := range map[string]string{
		"":                                "empty",
		"https://github.com":              "URL",
		"*.github.com":                    "wildcard",
		"github.com:443":                  "port",
		"github.com/x":                    "path",
		"[::1]":                           "brackets",
		"10.0.0.1":                        "IP address", // the proxy never matches addresses (M18)
		"2130706433":                      "IP address",
		"0x7f.1":                          "IP address",
		"a.0x7f":                          "IP address",
		"GitHub.com":                      "lowercase",
		"github.com.":                     "trailing dot",
		"-bad.com":                        "valid hostname",
		"bad_.com":                        "valid hostname",
		"a..b":                            "valid hostname",
		strings.Repeat("a.", 127) + "com": "253",
	} {
		err := ValidHost(bad)
		if err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("ValidHost(%q) = %v, want an error mentioning %q", bad, err, why)
		}
	}
}

func TestValidEnvName(t *testing.T) {
	for _, ok := range []string{"SHARP_IGNORE_GLOBAL_LIBVIPS", "PUPPETEER_SKIP_DOWNLOAD", "_x", "CYPRESS_INSTALL_BINARY"} {
		if err := ValidEnvName(ok); err != nil {
			t.Errorf("ValidEnvName(%q) = %v, want ok", ok, err)
		}
	}
	for _, bad := range []string{
		"NPM_TOKEN", "npm_token", "GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "NODE_AUTH_TOKEN", // decoys
		"PATH", "HOME", "HTTPS_PROXY", "https_proxy", "NODE_USE_ENV_PROXY", // set by guardpm
		"NODE_OPTIONS", "node_options", // would reach npm itself through the union (M20)
		"npm_config__authToken", "NPM_CONFIG_REGISTRY", "GUARDPM_DEBUG", "LD_PRELOAD", // reserved prefixes
		"1BAD", "has space", "a-b", "", // not names
	} {
		if err := ValidEnvName(bad); err == nil {
			t.Errorf("ValidEnvName(%q) = nil, want a refusal", bad)
		}
	}
}

func TestValidPackageName(t *testing.T) {
	for _, ok := range []string{"esbuild", "@img/sharp-linux-x64", "lodash.merge", "JSONStream"} {
		if err := ValidPackageName(ok); err != nil {
			t.Errorf("ValidPackageName(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"", "@scope", "@scope/", "has space", ".hidden", strings.Repeat("a", 215)} {
		if err := ValidPackageName(bad); err == nil {
			t.Errorf("ValidPackageName(%q) = nil, want an error", bad)
		}
	}
}

// ---- operations -------------------------------------------------------------------------

func TestAddPinNeverGrants(t *testing.T) {
	p := New()
	if !p.AddPin("esbuild", Pin{"0.25.0", intB}) {
		t.Fatal("AddPin on a new package reported no change")
	}
	e := p.Packages["esbuild"]
	if e.Permissions.BuildTools || e.Permissions.ExecOwnFiles || len(e.Permissions.Network)+len(e.Permissions.Env) != 0 {
		t.Errorf("an automatic pin granted something: %+v", e.Permissions)
	}
	if p.AddPin("esbuild", Pin{"0.25.0", intB}) {
		t.Error("pinning the same version twice reported a change")
	}
	p.AddPin("esbuild", Pin{"0.10.0", intA})
	p.AddPin("esbuild", Pin{"0.9.1", intA})
	var versions []string
	for _, pin := range p.Packages["esbuild"].Pins {
		versions = append(versions, pin.Version)
	}
	if !slices.Equal(versions, []string{"0.9.1", "0.10.0", "0.25.0"}) {
		t.Errorf("pins = %v, want semver order", versions)
	}
	if !e.Pinned(Pin{"0.25.0", intB}) || e.Pinned(Pin{"0.25.0", intA}) {
		t.Error("Pinned must match version AND integrity")
	}
}

func TestPrune(t *testing.T) {
	p := New()
	p.AddPin("a", Pin{"1.0.0", intA})
	p.AddPin("a", Pin{"2.0.0", intB})
	p.AddPin("gone", Pin{"1.0.0", intA})
	p.Grant("gone", Permissions{Network: []string{"example.com"}})

	removed := p.Prune([]Installed{{Name: "a", Pin: Pin{"2.0.0", intB}}})
	want := []Installed{{"a", Pin{"1.0.0", intA}}, {"gone", Pin{"1.0.0", intA}}}
	if !slices.Equal(removed, want) {
		t.Errorf("removed = %v, want %v", removed, want)
	}
	if _, ok := p.Packages["gone"]; ok {
		t.Error("an entry with no pins left must be removed, permissions and all (pruning only narrows)")
	}
	if pins := p.Packages["a"].Pins; len(pins) != 1 || pins[0].Version != "2.0.0" {
		t.Errorf("a's pins = %v", pins)
	}
}

func TestGrantMerges(t *testing.T) {
	p := New()
	p.AddPin("sharp", Pin{"0.34.2", intA})
	if !p.Grant("sharp", Permissions{Network: []string{"github.com"}}) {
		t.Error("first grant reported no change")
	}
	if !p.Grant("sharp", Permissions{Network: []string{"objects.githubusercontent.com", "github.com"}, Env: []string{"SHARP_X"}}) {
		t.Error("adding a host reported no change")
	}
	if p.Grant("sharp", Permissions{Network: []string{"github.com"}}) {
		t.Error("re-granting an existing host reported a change")
	}
	if p.Grant("sharp", Permissions{}) {
		t.Error("an empty grant reported a change")
	}
	got := p.Packages["sharp"].Permissions
	if !slices.Equal(got.Network, []string{"github.com", "objects.githubusercontent.com"}) || !slices.Equal(got.Env, []string{"SHARP_X"}) {
		t.Errorf("permissions = %+v", got)
	}
	p.Grant("sharp", Permissions{BuildTools: true})
	p.Grant("sharp", Permissions{}) // grants never revoke
	if !p.Packages["sharp"].Permissions.BuildTools {
		t.Error("a later grant turned buildTools off")
	}
}

func TestMarshalRefusesInvalidPolicies(t *testing.T) {
	p := New()
	p.Grant("esbuild", Permissions{Network: []string{"github.com"}}) // no pins
	if _, err := Marshal(p); err == nil || !strings.Contains(err.Error(), "must list at least one approved version") {
		t.Errorf("Marshal = %v, want a refusal for an entry without pins", err)
	}
	p.AddPin("esbuild", Pin{"0.25.0", intB})
	p.Grant("esbuild", Permissions{Env: []string{"NPM_TOKEN"}})
	if _, err := Marshal(p); err == nil || !strings.Contains(err.Error(), "NPM_TOKEN can't be granted") {
		t.Errorf("Marshal = %v, want a refusal for a reserved variable", err)
	}
}

func TestCloneAndEqual(t *testing.T) {
	p := mustLoad(t, golden(t, "canonical.json"))
	c := p.Clone()
	if !Equal(p, c) {
		t.Fatal("clone differs")
	}
	c.Grant("esbuild", Permissions{Network: []string{"example.com"}})
	c.Packages["better-sqlite3"].Pins[0].Version = "0.0.1"
	if Equal(p, c) || len(p.Packages["esbuild"].Permissions.Network) != 0 || p.Packages["better-sqlite3"].Pins[0].Version != "11.9.0" {
		t.Error("changing the clone changed the original")
	}
}

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"1.2.9", "1.2.10", -1}, {"1.10.0", "1.9.0", 1}, {"2.0.0", "2.0.0", 0},
		{"1.0.0-beta.1", "1.0.0", -1}, {"1.0.0", "1.0.0-rc.1", 1}, {"1.0.0-alpha", "1.0.0-beta", -1},
		{"weird", "1.0.0", 1}, // not semver: plain string order
	}
	for _, tt := range tests {
		if got := compareVersions(tt.a, tt.b); got != tt.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}

// ---- files ------------------------------------------------------------------------------

func TestReadWriteFile(t *testing.T) {
	dir := t.TempDir()
	p, exists, err := ReadFile(dir)
	if err != nil || exists || len(p.Packages) != 0 {
		t.Fatalf("missing file: %v %v %+v; want an empty policy", err, exists, p)
	}
	p = mustLoad(t, golden(t, "messy.json"))
	if err := WriteFile(dir, p); err != nil {
		t.Fatal(err)
	}
	written, _ := os.ReadFile(filepath.Join(dir, FileName))
	if string(written) != string(golden(t, "canonical.json")) {
		t.Errorf("written file isn't canonical:\n%s", written)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("temp files left behind: %v", entries)
	}
	back, exists, err := ReadFile(dir)
	if err != nil || !exists || !Equal(back, p) {
		t.Errorf("read back: %v %v", err, exists)
	}

	os.WriteFile(filepath.Join(dir, FileName), []byte(`{"schemaVersion":1,"packages":{},"extra":1}`), 0o644)
	if _, _, err := ReadFile(dir); err == nil {
		t.Error("ReadFile accepted an invalid policy")
	}
}
