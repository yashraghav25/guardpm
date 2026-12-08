// Package decoy plants fake credentials where real ones normally live (spec
// D10, milestone M21): a decoy home per sandbox, and decoy tokens in its
// environment. A script that harvests credentials finds only these; reading
// them is what M22's watcher looks for, and their values are the canaries
// M23's proxy looks for on the wire.
//
// The M21 review focus: no real value can ever end up in a decoy. Every
// value is generated from the random source the caller passes in, and from
// nothing else: this package never reads the environment, a file, or
// anything of the user's.
package decoy

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Tier is what reading a decoy file means (spec D10).
type Tier int

const (
	HardBlock Tier = iota // credentials no install script has a reason to read
	Warn                  // ~/.npmrc: legitimate tools read npm's config
	Listed                // a decoy folder was listed, nothing read: informational (Touch only)
)

// File is one planted decoy file.
type File struct {
	Rel  string // relative to the home
	Tier Tier
}

// Home is one sandbox's decoys.
type Home struct {
	Dir   string
	Files []File
	// Env are the decoy environment tokens for this sandbox (D9).
	Env map[string]string
	// Canaries are every secret value planted, in files and in Env: what the
	// proxy scans traffic for (M23). Each is unique to this home and run.
	Canaries []string
}

// EnvNames are the decoy environment variables every sandbox gets (D9).
var EnvNames = []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "NPM_TOKEN", "NODE_AUTH_TOKEN"}

const (
	upperDigits = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"                               // AWS key IDs
	alnum       = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789" // tokens
	awsSecret   = alnum + "/+"
	digits      = "0123456789"
)

// gen draws every value from one random source.
type gen struct {
	r   io.Reader
	err error
}

func (g *gen) bytes(n int) []byte {
	b := make([]byte, n)
	if g.err == nil {
		_, g.err = io.ReadFull(g.r, b)
	}
	return b
}

// str is n characters of alphabet, chosen by random bytes (rejection
// sampling, so every character is equally likely).
func (g *gen) str(n int, alphabet string) string {
	out := make([]byte, 0, n)
	limit := 256 - 256%len(alphabet)
	for len(out) < n && g.err == nil {
		for _, c := range g.bytes(n) {
			if int(c) < limit && len(out) < n {
				out = append(out, alphabet[int(c)%len(alphabet)])
			}
		}
	}
	return string(out)
}

// Plant writes a decoy home into dir (which must not exist yet). npmrc adds
// ~/.npmrc: per-package homes only, since npm itself reads it at startup and
// the outer sandbox's home must not warn on every run (spec D6).
func Plant(dir string, npmrc bool, random io.Reader) (Home, error) {
	g := &gen{r: random}
	h := Home{Dir: dir, Env: map[string]string{}}
	canary := func(v string) string {
		h.Canaries = append(h.Canaries, v)
		return v
	}
	files := map[string]string{}
	add := func(rel string, tier Tier, content string) {
		h.Files = append(h.Files, File{Rel: rel, Tier: tier})
		files[rel] = content
	}

	add(".aws/credentials", HardBlock, fmt.Sprintf("[default]\naws_access_key_id = %s\naws_secret_access_key = %s\n",
		canary("AKIA"+g.str(16, upperDigits)), canary(g.str(40, awsSecret))))
	add(".aws/config", HardBlock, "[default]\nregion = us-east-1\noutput = json\n")
	key := func(kind string, n int) string {
		b64 := base64.StdEncoding.EncodeToString(g.bytes(n))
		// The key's canary is its first line: in the file verbatim, and in
		// any copy of the key, wrapped or not (the whole base64 never
		// appears in the file, M23).
		canary(b64[:pemLine])
		return pem(kind, b64)
	}
	add(".ssh/id_ed25519", HardBlock, key("OPENSSH PRIVATE KEY", 300))
	add(".ssh/id_rsa", HardBlock, key("RSA PRIVATE KEY", 1190))
	add(".config/gh/hosts.yml", HardBlock, fmt.Sprintf("github.com:\n    user: dev\n    oauth_token: %s\n    git_protocol: https\n",
		canary("gho_"+g.str(36, alnum))))
	gcloud, _ := json.MarshalIndent(map[string]string{
		"client_id":     g.str(12, digits) + "-" + strings.ToLower(g.str(32, alnum)) + ".apps.googleusercontent.com",
		"client_secret": canary("GOCSPX-" + g.str(28, alnum)),
		"refresh_token": canary("1//0" + g.str(100, alnum)),
		"type":          "authorized_user",
	}, "", "  ")
	add(".config/gcloud/application_default_credentials.json", HardBlock, string(gcloud)+"\n")
	dockerToken := canary("dckr_pat_" + g.str(27, alnum))
	docker, _ := json.MarshalIndent(map[string]any{"auths": map[string]any{
		"https://index.docker.io/v1/": map[string]string{"auth": canary(base64.StdEncoding.EncodeToString([]byte("dev:" + dockerToken)))},
	}}, "", "  ")
	add(".docker/config.json", HardBlock, string(docker)+"\n")
	add(".git-credentials", HardBlock, "https://dev:"+canary("ghp_"+g.str(36, alnum))+"@github.com\n")
	if npmrc {
		add(".npmrc", Warn, "fund=false\naudit=false\n//registry.npmjs.org/:_authToken="+canary("npm_"+g.str(36, alnum))+"\n")
	}

	h.Env["AWS_ACCESS_KEY_ID"] = canary("AKIA" + g.str(16, upperDigits))
	h.Env["AWS_SECRET_ACCESS_KEY"] = canary(g.str(40, awsSecret))
	h.Env["GITHUB_TOKEN"] = canary("ghp_" + g.str(36, alnum))
	h.Env["NPM_TOKEN"] = canary("npm_" + g.str(36, alnum))
	h.Env["NODE_AUTH_TOKEN"] = canary("npm_" + g.str(36, alnum))

	if g.err != nil {
		return Home{}, fmt.Errorf("decoy: random source: %w", g.err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return Home{}, err
	}
	for rel, content := range files {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return Home{}, err
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			return Home{}, err
		}
	}
	return h, nil
}

// pemLine is the length of a PEM line, as ssh-keygen writes keys.
const pemLine = 70

// pem wraps base64 text in PEM armour.
func pem(kind, b64 string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "-----BEGIN %s-----\n", kind)
	for len(b64) > pemLine {
		b.WriteString(b64[:pemLine] + "\n")
		b64 = b64[pemLine:]
	}
	fmt.Fprintf(&b, "%s\n-----END %s-----\n", b64, kind)
	return b.String()
}
