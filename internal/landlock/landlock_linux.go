//go:build linux

package landlock

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// rulesetAttrV1 is the ABI 1 layout of struct landlock_ruleset_attr: only
// handled_access_fs. Every kernel with Landlock accepts this size, and the
// rights guardpm handles are all filesystem rights.
type rulesetAttrV1 struct {
	handledAccessFS uint64
}

// pathBeneathAttr mirrors the packed struct landlock_path_beneath_attr
// (12 bytes). Go adds 4 bytes of tail padding, which the kernel never reads:
// the syscall takes no size and reads exactly the packed 12.
type pathBeneathAttr struct {
	allowedAccess uint64
	parentFd      int32
}

// ABI returns the kernel's Landlock ABI version, or an error when Landlock
// is unavailable (an old kernel, or not enabled in the lsm= list).
func ABI() (int, error) {
	r, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		return 0, fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	return int(r), nil
}

// fileRights are the only rights the kernel accepts on a rule for a file
// (rather than a directory); anything else is EINVAL.
const fileRights = unix.LANDLOCK_ACCESS_FS_EXECUTE |
	unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
	unix.LANDLOCK_ACCESS_FS_READ_FILE |
	unix.LANDLOCK_ACCESS_FS_TRUNCATE |
	unix.LANDLOCK_ACCESS_FS_IOCTL_DEV

// writeRights is every right that changes the filesystem, as far as abi
// knows them. Handling a right the kernel doesn't know is EINVAL.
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

// Restrict applies r to the calling thread, for good. It locks the
// goroutine to its OS thread first: Landlock domains and no_new_privs belong
// to a thread, so the caller must exec (syscall.Exec) from this same
// goroutine without returning to the scheduler's other threads; the new
// program inherits the restriction.
//
// Every failure is returned, and the caller must then not run the script
// (spec D7: fail closed). A rule whose path doesn't exist is a failure too:
// the allowlist only names files guardpm resolved a moment ago.
func Restrict(r Rules) (Applied, error) {
	if len(r.Exec) == 0 {
		return Applied{}, ErrNoRules
	}
	abi, err := ABI()
	if err != nil {
		return Applied{}, err
	}
	a := Applied{ABI: abi, Writes: abi >= MinWriteABI}
	handled := uint64(unix.LANDLOCK_ACCESS_FS_EXECUTE)
	wr := writeRights(abi)
	if a.Writes {
		handled |= wr
	}

	runtime.LockOSThread() // never unlocked: this thread execs next
	attr := rulesetAttrV1{handledAccessFS: handled}
	rfd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return a, fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	defer unix.Close(int(rfd))

	for _, p := range r.Exec {
		if err := addRule(int(rfd), p, unix.LANDLOCK_ACCESS_FS_EXECUTE); err != nil {
			return a, err
		}
	}
	if a.Writes {
		for _, p := range r.Write {
			if err := addRule(int(rfd), p, wr); err != nil {
				return a, err
			}
		}
	}
	// Required by landlock_restrict_self for an unprivileged process; it
	// also means nothing exec'd afterwards can gain privileges (setuid).
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return a, fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", err)
	}
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, rfd, 0, 0); errno != 0 {
		return a, fmt.Errorf("landlock_restrict_self: %w", errno)
	}
	return a, nil
}

// addRule allows access beneath path (or on the file itself).
func addRule(rfd int, path string, access uint64) error {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("landlock rule for %s: %w", path, err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("landlock rule for %s: %w", path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		access &= fileRights
	}
	pb := pathBeneathAttr{allowedAccess: access, parentFd: int32(fd)}
	if _, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(rfd), unix.LANDLOCK_RULE_PATH_BENEATH,
		uintptr(unsafe.Pointer(&pb)), 0, 0, 0); errno != 0 {
		return fmt.Errorf("landlock rule for %s: %w", path, errno)
	}
	return nil
}
