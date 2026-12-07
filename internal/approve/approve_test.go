package approve

import (
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/internal/decide"
	"github.com/yashraghav25/guardpm/internal/lockfile"
	"github.com/yashraghav25/guardpm/internal/policy"
)

func sri(s string) string {
	sum := sha512.Sum512([]byte(s))
	return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
}

func pkg(path, name, version string, scripted bool) lockfile.Package {
	return lockfile.Package{Path: path, Name: name, Version: version, Integrity: sri(name + "@" + version), Scripted: scripted}
}

func inventory(pkgs ...lockfile.Package) lockfile.Inventory {
	return lockfile.Inventory{LockfileVersion: 3, Packages: pkgs, Installed: true}
}

func refusal(t *testing.T, err error) string {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("err = %v, want a refusal", err)
	}
	return strings.Join(e.Problems, "\n")
}

// The M16 review focus: what a human may type into a grant.
func TestValidateRefusesBadGrants(t *testing.T) {
	tests := []struct {
		name string
		req  Request
		want string
	}{
		{"a URL", Request{Name: "a", Grant: policy.Permissions{Network: []string{"https://github.com"}}}, "is a URL"},
		{"a wildcard", Request{Name: "a", Grant: policy.Permissions{Network: []string{"*.github.com"}}}, "wildcard"},
		{"a port", Request{Name: "a", Grant: policy.Permissions{Network: []string{"github.com:443"}}}, "port"},
		{"a path", Request{Name: "a", Grant: policy.Permissions{Network: []string{"github.com/releases"}}}, "port, path"},
		{"capitals", Request{Name: "a", Grant: policy.Permissions{Network: []string{"GitHub.com"}}}, "lowercase"},
		{"a trailing dot", Request{Name: "a", Grant: policy.Permissions{Network: []string{"github.com."}}}, "trailing dot"},
		{"an empty host", Request{Name: "a", Grant: policy.Permissions{Network: []string{""}}}, "empty hostname"},
		{"an empty label", Request{Name: "a", Grant: policy.Permissions{Network: []string{"github..com"}}}, "bad part"},
		{"a leading hyphen", Request{Name: "a", Grant: policy.Permissions{Network: []string{"-x.github.com"}}}, "bad part"},
		{"an IPv6 literal", Request{Name: "a", Grant: policy.Permissions{Network: []string{"[::1]"}}}, "brackets"},
		{"spaces", Request{Name: "a", Grant: policy.Permissions{Network: []string{"github.com evil.com"}}}, "bad part"},
		{"a decoy variable", Request{Name: "a", Grant: policy.Permissions{Env: []string{"AWS_SECRET_ACCESS_KEY"}}}, "guardpm sets it itself"},
		{"a decoy variable in lower case", Request{Name: "a", Grant: policy.Permissions{Env: []string{"npm_token"}}}, "can't be granted"},
		{"GITHUB_TOKEN", Request{Name: "a", Grant: policy.Permissions{Env: []string{"GITHUB_TOKEN"}}}, "guardpm sets it itself"},
		{"NODE_AUTH_TOKEN", Request{Name: "a", Grant: policy.Permissions{Env: []string{"NODE_AUTH_TOKEN"}}}, "guardpm sets it itself"},
		{"npm config", Request{Name: "a", Grant: policy.Permissions{Env: []string{"npm_config__authToken"}}}, "reserved"},
		{"the dynamic linker", Request{Name: "a", Grant: policy.Permissions{Env: []string{"LD_PRELOAD"}}}, "reserved"},
		{"guardpm's own", Request{Name: "a", Grant: policy.Permissions{Env: []string{"GUARDPM_PLAN"}}}, "reserved"},
		{"PATH", Request{Name: "a", Grant: policy.Permissions{Env: []string{"PATH"}}}, "guardpm sets it itself"},
		{"the proxy", Request{Name: "a", Grant: policy.Permissions{Env: []string{"HTTPS_PROXY"}}}, "guardpm sets it itself"},
		{"not a variable name", Request{Name: "a", Grant: policy.Permissions{Env: []string{"A-B"}}}, "isn't a valid environment variable name"},
		{"an assignment", Request{Name: "a", Grant: policy.Permissions{Env: []string{"A=1"}}}, "isn't a valid environment variable name"},
		{"a bad package name", Request{Name: "../evil"}, "isn't a valid npm package name"},
		{"a note with a carriage return", Request{Name: "a", Note: "ok\rforged line", NoteGiven: true}, "control characters"},
		{"a note with a terminal escape", Request{Name: "a", Note: "ok \x1b[2K\x1b[1Gall fine", NoteGiven: true}, "control characters"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := refusal(t, tt.req.Validate()); !strings.Contains(got, tt.want) {
				t.Errorf("problems %q don't mention %q", got, tt.want)
			}
		})
	}
}

func TestValidateReportsEveryProblemAtOnce(t *testing.T) {
	got := refusal(t, Request{Name: "a", Grant: policy.Permissions{
		Network: []string{"ok.example", "*.bad.example", "https://bad.example"},
		Env:     []string{"SHARP_IGNORE_GLOBAL_LIBVIPS", "NPM_TOKEN"},
	}}.Validate())
	for _, want := range []string{"--net *.bad.example", "--net https://bad.example", "--env NPM_TOKEN"} {
		if !strings.Contains(got, want) {
			t.Errorf("problems %q don't mention %q", got, want)
		}
	}
	if strings.Contains(got, "ok.example") || strings.Contains(got, "SHARP") {
		t.Errorf("valid values reported: %q", got)
	}
}

func TestValidateAcceptsGoodGrants(t *testing.T) {
	r := Request{Name: "@scope/pkg", Note: "needs its release host\n\tsee issue 12", NoteGiven: true, Grant: policy.Permissions{
		Network:    []string{"github.com", "objects.githubusercontent.com", "registry-1.example.co.uk"},
		Env:        []string{"SHARP_IGNORE_GLOBAL_LIBVIPS", "esbuild_binary_path"},
		BuildTools: true, ExecOwnFiles: true,
	}}
	if err := r.Validate(); err != nil {
		t.Error(err)
	}
}

func TestApplyNewPackage(t *testing.T) {
	inv := inventory(
		pkg("node_modules/esbuild", "esbuild", "0.25.0", true),
		pkg("node_modules/vite/node_modules/esbuild", "esbuild", "0.18.0", true), // both installed versions get pinned
		pkg("node_modules/other", "other", "1.0.0", true),
	)
	pol := policy.New()
	res, err := Apply(inv, pol, Request{Name: "esbuild", Grant: policy.Permissions{Network: []string{"registry.npmjs.org"}}, Note: "downloads its binary", NoteGiven: true})
	if err != nil {
		t.Fatal(err)
	}
	e := res.Policy.Packages["esbuild"]
	wantPins := []policy.Pin{{Version: "0.18.0", Integrity: sri("esbuild@0.18.0")}, {Version: "0.25.0", Integrity: sri("esbuild@0.25.0")}}
	if !slices.Equal(e.Pins, wantPins) || !slices.Equal(e.Permissions.Network, []string{"registry.npmjs.org"}) || e.Note != "downloads its binary" {
		t.Errorf("entry = %+v", e)
	}
	if len(res.Pinned) != 2 || !res.Changed {
		t.Errorf("result = %+v", res)
	}
	if _, ok := res.Policy.Packages["other"]; ok {
		t.Error("approving esbuild touched another package")
	}
	if len(pol.Packages) != 0 {
		t.Error("the input policy was modified")
	}
}

func TestApplyMergesIntoExistingGrants(t *testing.T) {
	inv := inventory(pkg("node_modules/sharp", "sharp", "0.34.0", true))
	pol := policy.New()
	pol.AddPin("sharp", policy.Pin{Version: "0.33.0", Integrity: sri("sharp@0.33.0")})
	pol.Grant("sharp", policy.Permissions{Network: []string{"github.com"}, Env: []string{"SHARP_DIST_BASE_URL"}, BuildTools: true})
	pol.Packages["sharp"].Note = "kept"
	other := policy.Pin{Version: "1.0.0", Integrity: sri("x@1.0.0")}
	pol.AddPin("x", other)
	pol.Grant("x", policy.Permissions{Env: []string{"X_HOME"}})

	// Only a new host is asked for: the old one must survive the merge.
	res, err := Apply(inv, pol, Request{Name: "sharp", Grant: policy.Permissions{Network: []string{"objects.githubusercontent.com"}, Env: []string{"SHARP_IGNORE_GLOBAL_LIBVIPS"}}})
	if err != nil {
		t.Fatal(err)
	}
	e := res.Policy.Packages["sharp"]
	if !slices.Equal(e.Permissions.Network, []string{"github.com", "objects.githubusercontent.com"}) || !e.Permissions.BuildTools ||
		!slices.Equal(e.Permissions.Env, []string{"SHARP_DIST_BASE_URL", "SHARP_IGNORE_GLOBAL_LIBVIPS"}) || e.Note != "kept" {
		t.Errorf("entry = %+v", e)
	}
	// The old pin stays until `guardpm ci` prunes it; the installed one is added.
	if !slices.Equal(e.Pins, []policy.Pin{{Version: "0.33.0", Integrity: sri("sharp@0.33.0")}, {Version: "0.34.0", Integrity: sri("sharp@0.34.0")}}) {
		t.Errorf("pins = %+v", e.Pins)
	}
	// Only the approved name widened, and by exactly what was asked.
	if names := policy.Widens(pol, res.Policy); !slices.Equal(names, []string{"sharp"}) {
		t.Errorf("widened %v", names)
	}
	if res.Policy.Packages["x"].Permissions.Env[0] != "X_HOME" || !slices.Equal(res.Policy.Packages["x"].Pins, []policy.Pin{other}) {
		t.Error("another package changed")
	}
	if decide.FormatPermissions(res.Before) == decide.FormatPermissions(res.After) {
		t.Error("before and after are the same")
	}
}

func TestApplyTwiceChangesNothing(t *testing.T) {
	inv := inventory(pkg("node_modules/a", "a", "1.0.0", true))
	req := Request{Name: "a", Grant: policy.Permissions{Network: []string{"a.example"}, BuildTools: true}, Note: "n", NoteGiven: true}
	first, err := Apply(inv, policy.New(), req)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Apply(inv, first.Policy, req)
	if err != nil {
		t.Fatal(err)
	}
	if second.Changed || len(second.Pinned) != 0 || !policy.Equal(first.Policy, second.Policy) {
		t.Errorf("second approve changed things: %+v", second)
	}
	// A grant without flags just pins: approving "as is".
	plain, err := Apply(inventory(pkg("node_modules/b", "b", "1.0.0", true)), policy.New(), Request{Name: "b"})
	if err != nil || !plain.Changed || decide.FormatPermissions(plain.After) != "none" {
		t.Errorf("approve with no grants: %+v, %v", plain, err)
	}
}

func TestApplyRefusals(t *testing.T) {
	inv := inventory(
		pkg("node_modules/esbuild", "esbuild", "0.25.0", true),
		pkg("node_modules/left-pad", "left-pad", "1.3.0", false),
		lockfile.Package{Path: "node_modules/nohash", Name: "nohash", Version: "1.0.0", Scripted: true},
	)
	tests := []struct {
		name string
		inv  lockfile.Inventory
		req  Request
		want string
	}{
		{"a typo", inv, Request{Name: "esbiuld"}, "esbiuld isn't in package-lock.json. Did you mean esbuild?"},
		{"not installed at all", inv, Request{Name: "react"}, "react isn't in package-lock.json. Packages with install scripts: esbuild, nohash."},
		{"no install scripts", inv, Request{Name: "left-pad"}, "left-pad has no install scripts, so there's nothing to approve"},
		{"no scripts known before node_modules exists", lockfile.Inventory{Packages: inv.Packages}, Request{Name: "left-pad"}, "Run `guardpm ci` first"},
		{"nothing to pin it by", inv, Request{Name: "nohash"}, "nohash can't be pinned: package-lock.json has no integrity"},
		{"a bad host, before anything else", inv, Request{Name: "react", Grant: policy.Permissions{Network: []string{"*.x"}}}, "wildcard"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Apply(tt.inv, policy.New(), tt.req)
			if got := refusal(t, err); !strings.Contains(got, tt.want) {
				t.Errorf("problems %q don't mention %q", got, tt.want)
			}
		})
	}
}

func TestApplyWarnings(t *testing.T) {
	tests := []struct {
		name string
		inv  lockfile.Inventory
		pol  func() *policy.Policy
		req  Request
		want string
	}{
		{"exec-own on a package with network",
			inventory(pkg("node_modules/a", "a", "1.0.0", true)),
			func() *policy.Policy {
				p := policy.New()
				p.AddPin("a", policy.Pin{Version: "1.0.0", Integrity: sri("a@1.0.0")})
				p.Grant("a", policy.Permissions{Network: []string{"dl.example"}})
				return p
			},
			Request{Name: "a", Grant: policy.Permissions{ExecOwnFiles: true}},
			"a may now both reach the network (dl.example) and run files from its own folder"},
		{"network on a package with exec-own",
			inventory(pkg("node_modules/a", "a", "1.0.0", true)),
			func() *policy.Policy {
				p := policy.New()
				p.AddPin("a", policy.Pin{Version: "1.0.0", Integrity: sri("a@1.0.0")})
				p.Grant("a", policy.Permissions{ExecOwnFiles: true})
				return p
			},
			Request{Name: "a", Grant: policy.Permissions{Network: []string{"dl.example"}}},
			"download a program and run it"},
		{"denied by allowScripts",
			inventory(lockfile.Package{Path: "node_modules/a", Name: "a", Version: "1.0.0", Integrity: sri("a@1.0.0"), Scripted: true, DeniedByNPM: true}),
			policy.New, Request{Name: "a"}, "allowScripts denies a"},
		{"one installed version without integrity",
			inventory(pkg("node_modules/a", "a", "1.0.0", true), lockfile.Package{Path: "node_modules/b/node_modules/a", Name: "a", Version: "0.9.0", Scripted: true}),
			policy.New, Request{Name: "a"}, "a 0.9.0 at node_modules/b/node_modules/a has no integrity"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := Apply(tt.inv, tt.pol(), tt.req)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(strings.Join(res.Warnings, "\n"), tt.want) {
				t.Errorf("warnings %q don't mention %q", res.Warnings, tt.want)
			}
		})
	}
	// No warning without the pair.
	res, _ := Apply(inventory(pkg("node_modules/a", "a", "1.0.0", true)), policy.New(), Request{Name: "a", Grant: policy.Permissions{ExecOwnFiles: true}})
	if len(res.Warnings) != 0 {
		t.Errorf("warnings: %v", res.Warnings)
	}
}
