package watch

import "golang.org/x/sys/unix"

const auditArch = unix.AUDIT_ARCH_X86_64

var (
	otherAlways = []uint32{unix.SYS_CREAT}
	openCalls   = map[uint32]uint32{unix.SYS_OPENAT: 2, unix.SYS_OPEN: 1} // call to its flags' argument
)
