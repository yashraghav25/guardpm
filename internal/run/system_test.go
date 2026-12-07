package run

import (
	"os"
	"path/filepath"
	"testing"
)

// D17: a failed optional package goes, with the bin links into it, and
// nothing else does.
func TestRemovePackage(t *testing.T) {
	project := t.TempDir()
	nm := filepath.Join(project, "node_modules")
	for _, dir := range []string{"@scope/opt/bin", "keep/bin", ".bin"} {
		if err := os.MkdirAll(filepath.Join(nm, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(nm, "@scope/opt/bin/cli.js"), nil, 0o755)
	os.WriteFile(filepath.Join(nm, "keep/bin/cli.js"), nil, 0o755)
	os.Symlink("../@scope/opt/bin/cli.js", filepath.Join(nm, ".bin/opt"))
	os.Symlink("../keep/bin/cli.js", filepath.Join(nm, ".bin/keep"))
	os.Symlink("../@scope/opt-other/cli.js", filepath.Join(nm, ".bin/prefix")) // a sibling whose name starts the same

	if err := removePackage(project, "node_modules/@scope/opt"); err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{"@scope/opt", ".bin/opt"} {
		if _, err := os.Lstat(filepath.Join(nm, gone)); !os.IsNotExist(err) {
			t.Errorf("%s is still there", gone)
		}
	}
	for _, kept := range []string{"keep/bin/cli.js", ".bin/keep", ".bin/prefix", "@scope"} {
		if _, err := os.Lstat(filepath.Join(nm, kept)); err != nil {
			t.Errorf("%s was removed: %v", kept, err)
		}
	}
}

func TestRemovePackageRefusesWhatIsntAnInstallPath(t *testing.T) {
	project := t.TempDir()
	os.MkdirAll(filepath.Join(project, "node_modules/a"), 0o755)
	os.WriteFile(filepath.Join(project, "package.json"), []byte("{}"), 0o644)
	for _, p := range []string{"", ".", "node_modules", "node_modules/", "node_modules/a/node_modules", "node_modules/../package.json",
		"node_modules/a/../..", "/etc", "src", "node_modules/./a", "node_modules//a"} {
		if err := removePackage(project, p); err == nil {
			t.Errorf("removePackage accepted %q", p)
		}
	}
	for _, kept := range []string{"node_modules/a", "package.json"} {
		if _, err := os.Stat(filepath.Join(project, kept)); err != nil {
			t.Errorf("%s was removed", kept)
		}
	}
}
