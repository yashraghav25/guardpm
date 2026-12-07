package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// rulesetAttrV1 is the ABI 1 layout of struct landlock_ruleset_attr. Every
// kernel with Landlock accepts this size, so we don't depend on newer fields.
type rulesetAttrV1 struct {
	handledAccessFS uint64
}

// pathBeneathAttr mirrors the packed struct landlock_path_beneath_attr
// (12 bytes). Go adds 4 bytes of tail padding, which the kernel never reads.
type pathBeneathAttr struct {
	allowedAccess uint64
	parentFd      int32
}

// fileRights are the access rights that may be granted on a regular file
// (as opposed to a directory); the kernel rejects others with EINVAL.
const fileRights = unix.LANDLOCK_ACCESS_FS_EXECUTE |
	unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
	unix.LANDLOCK_ACCESS_FS_READ_FILE |
	unix.LANDLOCK_ACCESS_FS_TRUNCATE |
	unix.LANDLOCK_ACCESS_FS_IOCTL_DEV

func landlockABI() (int, error) {
	r, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if e != 0 {
		return 0, fmt.Errorf("landlock unavailable: %w", e)
	}
	return int(r), nil
}

// writeRights is every right that modifies the filesystem, for the given ABI.
func writeRights(abi int) uint64 {
	r := uint64(unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
		unix.LANDLOCK_ACCESS_FS_REMOVE_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_CHAR | unix.LANDLOCK_ACCESS_FS_MAKE_DIR |
		unix.LANDLOCK_ACCESS_FS_MAKE_REG | unix.LANDLOCK_ACCESS_FS_MAKE_SOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_FIFO | unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM)
	if abi >= 2 {
		r |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if abi >= 3 {
		r |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	return r
}

// cmdLandlockExec is the stand-in for guardpm's __exec: build a Landlock
// ruleset that handles EXECUTE (and, with --write, every write right), allow
// only the listed paths, restrict this thread, then exec the command.
//
// landlock_restrict_self applies to the calling thread only, so the thread is
// locked and the exec happens on that same thread; the new program inherits
// the domain.
func cmdLandlockExec(args []string) error {
	fs := flag.NewFlagSet("landlock-exec", flag.ContinueOnError)
	execs := fs.String("exec", "", "comma-separated files/dirs allowed to execute (beneath)")
	writes := fs.String("write", "", "comma-separated dirs/files allowed to be written; empty = writes not handled")
	if err := fs.Parse(args); err != nil {
		return err
	}
	argv := fs.Args()
	if len(argv) == 0 {
		return fmt.Errorf("missing command after --")
	}
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return err
	}
	abi, err := landlockABI()
	if err != nil {
		return err
	}

	handled := uint64(unix.LANDLOCK_ACCESS_FS_EXECUTE)
	wr := writeRights(abi)
	if *writes != "" {
		handled |= wr
	}

	runtime.LockOSThread()
	attr := rulesetAttrV1{handledAccessFS: handled}
	rfd, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if e != 0 {
		return fmt.Errorf("create ruleset: %w", e)
	}

	addRule := func(p string, access uint64) error {
		fd, err := unix.Open(p, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("open %s: %w", p, err)
		}
		defer unix.Close(fd)
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return fmt.Errorf("stat %s: %w", p, err)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			access &= fileRights
		}
		pb := pathBeneathAttr{allowedAccess: access, parentFd: int32(fd)}
		_, _, e := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, rfd, unix.LANDLOCK_RULE_PATH_BENEATH,
			uintptr(unsafe.Pointer(&pb)), 0, 0, 0)
		if e != 0 {
			return fmt.Errorf("add rule %s: %w", p, e)
		}
		return nil
	}
	for _, p := range splitCSV(*execs) {
		if err := addRule(p, unix.LANDLOCK_ACCESS_FS_EXECUTE); err != nil {
			return err
		}
	}
	for _, p := range splitCSV(*writes) {
		if err := addRule(p, wr); err != nil {
			return err
		}
	}

	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	if _, _, e := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, rfd, 0, 0); e != 0 {
		return fmt.Errorf("restrict self: %w", e)
	}
	unix.Close(int(rfd))
	return unix.Exec(path, argv, os.Environ())
}
