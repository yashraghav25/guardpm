package watch

import "golang.org/x/sys/unix"

const auditArch = unix.AUDIT_ARCH_AARCH64

var (
	otherAlways []uint32
	openCalls   = map[uint32]uint32{unix.SYS_OPENAT: 2} // call to its flags' argument
)
