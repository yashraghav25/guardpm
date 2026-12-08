package allow

import (
	"debug/elf"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// OS is the real filesystem.
type OS struct{}

func (OS) Realpath(p string) (string, error) { return filepath.EvalSymlinks(p) }

func (OS) IsExecutableFile(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0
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
