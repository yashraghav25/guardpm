package runplan

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// M25: the end of a package's output, from the shim's two files.
func TestOutputTail(t *testing.T) {
	p := &Plan{OutputDir: t.TempDir()}
	path := p.OutputFile("node_modules/@scope/a/node_modules/b")
	if filepath.Dir(path) != p.OutputDir || len(filepath.Base(path)) > 40 {
		t.Errorf("output file %s", path)
	}
	if p.OutputFile("node_modules/a") == p.OutputFile("node_modules/b") {
		t.Error("two packages share an output file")
	}
	if OutputTail(path, 30) != nil {
		t.Error("output from nothing")
	}
	var old, cur strings.Builder
	for i := range 40 {
		fmt.Fprintf(&old, "old %d\n", i)
	}
	cur.WriteString("progress 10%\rprogress 50%\rprogress 100%\n")
	cur.WriteString(strings.Repeat("x", 500) + "\n")
	cur.WriteString("last line   \n\n\n")
	os.WriteFile(path+".1", []byte(old.String()), 0o600)
	os.WriteFile(path, []byte(cur.String()), 0o600)
	got := OutputTail(path, 5)
	want := []string{"old 38", "old 39", "progress 100%", strings.Repeat("x", 300) + "…", "last line"}
	if !slices.Equal(got, want) {
		t.Errorf("tail\n got %q\nwant %q", got, want)
	}
	if (&Plan{}).OutputFile("node_modules/a") != "" {
		t.Error("an output file without an output folder")
	}
}
