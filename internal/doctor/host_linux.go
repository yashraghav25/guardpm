//go:build linux

package doctor

import (
	"fmt"

	"golang.org/x/sys/unix"
)

func (realHost) KernelRelease() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return ""
	}
	return unix.ByteSliceToString(u.Release[:])
}

// LandlockABI asks the kernel for its Landlock ABI version
// (landlock_create_ruleset with the VERSION flag, as in the M2 spike).
func (realHost) LandlockABI() (int, error) {
	r, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		return 0, fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	return int(r), nil
}
