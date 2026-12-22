package allow

import (
	"debug/elf"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// OS is the real filesystem.
type OS struct{}

func (OS) Realpath(p string) (string, error) { return filepath.EvalSymlinks(p) }

// IsExecutableFile: a regular file with an execute bit that is neither
// setuid nor setgid. A privileged program is never allowed, whatever its
// name: no_new_privs would already stop it gaining privileges, and nothing
// a script needs is one.
func (OS) IsExecutableFile(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0 &&
		fi.Mode()&(os.ModeSetuid|os.ModeSetgid) == 0
}

func (OS) IsDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// Interpreter reads PT_INTERP from an ELF file; "" for anything else.
func (OS) Interpreter(p string) (string, error) {
	f, err := elf.Open(p)
	if err != nil {
		var format *elf.FormatError
		if errors.As(err, &format) {
			return "", nil // not ELF: a script
		}
		return "", err
	}
	defer f.Close()
	for _, prog := range f.Progs {
		if prog.Type != elf.PT_INTERP {
			continue
		}
		b := make([]byte, prog.Filesz)
		if _, err := prog.ReadAt(b, 0); err != nil {
			return "", err
		}
		return strings.TrimRight(string(b), "\x00"), nil
	}
	return "", nil
}

// IsSetID: p exists and is setuid or setgid.
func (OS) IsSetID(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0
}

func (OS) Shebang(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	b := make([]byte, 128)
	n, _ := io.ReadFull(f, b)
	line, _, _ := strings.Cut(string(b[:n]), "\n")
	if !strings.HasPrefix(line, "#!") {
		return ""
	}
	return strings.TrimSuffix(line[2:], "\r")
}

func (OS) List(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name()
	}
	return names
}
