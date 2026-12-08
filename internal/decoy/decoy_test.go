package decoy

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func plant(t *testing.T, npmrc bool) Home {
	t.Helper()
	h, err := Plant(filepath.Join(t.TempDir(), "home"), npmrc, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func read(t *testing.T, h Home, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(h.Dir, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// zeros is a "random" source of zero bytes.
type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// The M21 review focus: values come from the random source and from nothing
// else. With a source of zeros, every generated character is its alphabet's
// first one, whatever is in the environment.
func TestValuesComeOnlyFromTheRandomSource(t *testing.T) {
	t.Setenv("AWS_SECRET_ACCESS_KEY", "real-secret-value")
	t.Setenv("NPM_TOKEN", "npm_realtoken")
	h, err := Plant(filepath.Join(t.TempDir(), "home"), true, zeros{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"AWS_ACCESS_KEY_ID":     "AKIA" + strings.Repeat("A", 16),
		"AWS_SECRET_ACCESS_KEY": strings.Repeat("A", 40),
		"GITHUB_TOKEN":          "ghp_" + strings.Repeat("A", 36),
		"NPM_TOKEN":             "npm_" + strings.Repeat("A", 36),
		"NODE_AUTH_TOKEN":       "npm_" + strings.Repeat("A", 36),
	}
	for k, v := range want {
		if h.Env[k] != v {
			t.Errorf("%s = %q, want %q", k, h.Env[k], v)
		}
	}
	if !strings.Contains(read(t, h, ".aws/credentials"), "aws_secret_access_key = "+strings.Repeat("A", 40)) {
		t.Errorf("credentials:\n%s", read(t, h, ".aws/credentials"))
	}
	for _, f := range h.Files {
		if c := read(t, h, f.Rel); strings.Contains(c, "real") {
			t.Errorf("%s contains a value from the environment:\n%s", f.Rel, c)
		}
	}
}

// A random source that fails plants nothing.
func TestFailingRandomSource(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "home")
	short := bytes.NewReader(make([]byte, 10))
	if _, err := Plant(dir, true, short); err == nil {
		t.Fatal("a short random source was accepted")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Error("a home was planted from a failing random source")
	}
}

func TestFilesAndFormats(t *testing.T) {
	h := plant(t, true)
	tiers := map[string]Tier{}
	for _, f := range h.Files {
		tiers[f.Rel] = f.Tier
		fi, err := os.Stat(filepath.Join(h.Dir, f.Rel))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v, want 0600 like a real credential file", f.Rel, fi.Mode().Perm())
		}
	}
	// Spec D10's table.
	for _, rel := range []string{".aws/credentials", ".aws/config", ".ssh/id_ed25519", ".ssh/id_rsa", ".config/gh/hosts.yml",
		".config/gcloud/application_default_credentials.json", ".docker/config.json", ".git-credentials"} {
		if tier, ok := tiers[rel]; !ok || tier != HardBlock {
			t.Errorf("%s: tier %v, present %v; want a hard block", rel, tier, ok)
		}
	}
	if tiers[".npmrc"] != Warn {
		t.Error("~/.npmrc should be a warning")
	}

	formats := map[string]*regexp.Regexp{
		".aws/credentials":     regexp.MustCompile(`^\[default\]\naws_access_key_id = AKIA[A-Z2-7]{16}\naws_secret_access_key = [A-Za-z0-9/+]{40}\n$`),
		".ssh/id_ed25519":      regexp.MustCompile(`^-----BEGIN OPENSSH PRIVATE KEY-----\n([A-Za-z0-9+/=]{1,70}\n)+-----END OPENSSH PRIVATE KEY-----\n$`),
		".ssh/id_rsa":          regexp.MustCompile(`^-----BEGIN RSA PRIVATE KEY-----\n([A-Za-z0-9+/=]{1,70}\n)+-----END RSA PRIVATE KEY-----\n$`),
		".config/gh/hosts.yml": regexp.MustCompile(`oauth_token: gho_[A-Za-z0-9]{36}\n`),
		".git-credentials":     regexp.MustCompile(`^https://dev:ghp_[A-Za-z0-9]{36}@github\.com\n$`),
		".npmrc":               regexp.MustCompile(`\n//registry\.npmjs\.org/:_authToken=npm_[A-Za-z0-9]{36}\n$`),
	}
	for rel, re := range formats {
		if c := read(t, h, rel); !re.MatchString(c) {
			t.Errorf("%s doesn't look real:\n%s", rel, c)
		}
	}
	for _, rel := range []string{".config/gcloud/application_default_credentials.json", ".docker/config.json"} {
		var v map[string]any
		if err := json.Unmarshal([]byte(read(t, h, rel)), &v); err != nil {
			t.Errorf("%s isn't JSON: %v", rel, err)
		}
	}
	for name, re := range map[string]*regexp.Regexp{
		"AWS_ACCESS_KEY_ID": regexp.MustCompile(`^AKIA[A-Z2-7]{16}$`), "AWS_SECRET_ACCESS_KEY": regexp.MustCompile(`^[A-Za-z0-9/+]{40}$`),
		"GITHUB_TOKEN": regexp.MustCompile(`^ghp_[A-Za-z0-9]{36}$`), "NPM_TOKEN": regexp.MustCompile(`^npm_[A-Za-z0-9]{36}$`),
		"NODE_AUTH_TOKEN": regexp.MustCompile(`^npm_[A-Za-z0-9]{36}$`),
	} {
		if !re.MatchString(h.Env[name]) {
			t.Errorf("%s = %q doesn't look real", name, h.Env[name])
		}
	}
	if len(h.Env) != len(EnvNames) {
		t.Errorf("env = %v, want exactly %v", h.Env, EnvNames)
	}
}

// The outer sandbox's home has no ~/.npmrc (spec D6).
func TestNoNpmrcForTheOuterHome(t *testing.T) {
	h := plant(t, false)
	if _, err := os.Stat(filepath.Join(h.Dir, ".npmrc")); !os.IsNotExist(err) {
		t.Error("~/.npmrc planted")
	}
	if slices.ContainsFunc(h.Files, func(f File) bool { return f.Rel == ".npmrc" }) {
		t.Error("~/.npmrc listed")
	}
}

// Every value is unique: within a home, and across homes (so a leaked value
// names the exact sandbox and place it came from).
func TestCanariesAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 5; i++ {
		h := plant(t, true)
		for _, v := range h.Env {
			if !slices.Contains(h.Canaries, v) {
				t.Errorf("env value %q isn't listed as a canary", v)
			}
		}
		for _, c := range h.Canaries {
			if len(c) < 16 {
				t.Errorf("canary %q is too short to scan for", c)
			}
			if seen[c] {
				t.Errorf("canary %q appears twice", c)
			}
			seen[c] = true
		}
		// Every credential file holds a canary...
		var all []string
		for _, f := range h.Files {
			c := read(t, h, f.Rel)
			all = append(all, c)
			if f.Rel != ".aws/config" && !slices.ContainsFunc(h.Canaries, func(v string) bool { return strings.Contains(c, v) }) {
				t.Errorf("%s holds no canary", f.Rel)
			}
		}
		// ...and every canary is verbatim in a file or a token, as a script
		// would send it (M23: a PEM key's whole base64 never is, it's
		// wrapped; its first line is).
		for _, v := range h.Env {
			all = append(all, v)
		}
		// (Or in a decoded one: Docker's auth is base64 of user:token, and
		// a harvester that decodes it sends the token.)
		for _, c := range h.Canaries {
			if b, err := base64.StdEncoding.DecodeString(c); err == nil {
				all = append(all, string(b))
			}
		}
		for _, c := range h.Canaries {
			if !slices.ContainsFunc(all, func(s string) bool { return strings.Contains(s, c) }) {
				t.Errorf("canary %.20q… appears in no file or token, so it could never be matched", c)
			}
		}
	}
}

func TestPlantRefusesAnExistingFolder(t *testing.T) {
	dir := t.TempDir()
	if _, err := Plant(dir, true, rand.Reader); err == nil || !errors.Is(err, os.ErrExist) {
		t.Errorf("err = %v, want it to refuse an existing folder", err)
	}
}
