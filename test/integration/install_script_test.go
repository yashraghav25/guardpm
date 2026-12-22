//go:build integration

package integration

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/test/harness"
)

func TestInstallScript(t *testing.T) {
	binary, err := os.ReadFile(guardpmBin)
	if err != nil {
		t.Fatal(err)
	}
	script, err := filepath.Abs("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	good := fmt.Sprintf("%x  guardpm-linux-amd64\n", sha256.Sum256(binary))
	for _, tt := range []struct {
		name, version, path, sums string
		code                      int
		want                      string
	}{
		{"latest", "", "/latest/download/", good, 0, "Installed guardpm dev"},
		{"a version", "v0.1.0", "/download/v0.1.0/", good, 0, "Installed guardpm dev"},
		{"wrong checksum", "", "/latest/download/", strings.Repeat("0", 64) + "  guardpm-linux-amd64\n", 1, "doesn't match its SHA-256: nothing was installed"},
		{"not in SHA256SUMS", "", "/latest/download/", strings.Repeat("0", 64) + "  other\n", 1, "SHA256SUMS doesn't list guardpm-linux-amd64"},
		{"no such release", "v9.9.9", "/download/v0.1.0/", good, 1, "couldn't download"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case tt.path + "guardpm-linux-amd64":
					w.Write(binary)
				case tt.path + "SHA256SUMS":
					fmt.Fprint(w, tt.sums)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			bin := t.TempDir()
			r := harness.Exec(t, bin, []string{
				"PATH=" + os.Getenv("PATH"), "GUARDPM_BIN_DIR=" + bin,
				"GUARDPM_RELEASES_URL=" + srv.URL, "GUARDPM_VERSION=" + tt.version,
			}, "sh", script)
			if r.Code != tt.code || !strings.Contains(r.Stdout+r.Stderr, tt.want) {
				t.Errorf("exit %d, want %d and %q\n%s%s", r.Code, tt.code, tt.want, r.Stdout, r.Stderr)
			}
			if _, err := os.Stat(filepath.Join(bin, "guardpm")); (err == nil) != (tt.code == 0) {
				t.Errorf("binary installed: %v", err == nil)
			}
		})
	}
}
