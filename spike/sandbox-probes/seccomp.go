package main

import (
	"bytes"
	"encoding/binary"

	"golang.org/x/sys/unix"
)

// filterSpec describes a seccomp filter to try on the OUTER sandbox. The
// question for each one: can the inner bwrap still start underneath it?
type filterSpec struct {
	name        string
	purpose     string
	eperm       []uint32 // syscalls answered with EPERM
	enosys      []uint32 // syscalls answered with ENOSYS (forces libc fallbacks)
	noNewUserNS bool     // clone() with CLONE_NEWUSER answered with EPERM
}

var filters = []filterSpec{
	{
		name:    "ptrace-only",
		purpose: "smallest possible hardening",
		eperm:   []uint32{unix.SYS_PTRACE},
	},
	{
		name:    "hardening",
		purpose: "a realistic default-deny list for install scripts (no namespace-related syscalls)",
		eperm: []uint32{
			unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV,
			unix.SYS_KEYCTL, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY,
			unix.SYS_BPF, unix.SYS_PERF_EVENT_OPEN, unix.SYS_USERFAULTFD,
			unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
			unix.SYS_KEXEC_LOAD, unix.SYS_KEXEC_FILE_LOAD,
			unix.SYS_INIT_MODULE, unix.SYS_FINIT_MODULE, unix.SYS_DELETE_MODULE,
			unix.SYS_IOPL, unix.SYS_IOPERM, unix.SYS_SWAPON, unix.SYS_SWAPOFF,
			unix.SYS_REBOOT, unix.SYS_ACCT, unix.SYS_SETTIMEOFDAY, unix.SYS_CLOCK_SETTIME,
		},
	},
	{
		name:        "block-userns",
		purpose:     "control: what a typical container profile does; nesting is expected to FAIL",
		eperm:       []uint32{unix.SYS_UNSHARE, unix.SYS_SETNS},
		enosys:      []uint32{unix.SYS_CLONE3},
		noNewUserNS: true,
	},
}

// buildFilter compiles a filterSpec into a classic-BPF program in the raw
// sock_filter layout bwrap's --seccomp FD expects (what seccomp_export_bpf
// produces).
func buildFilter(f filterSpec) []byte {
	const (
		ldW  = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		jeq  = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		jset = unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K
		ret  = unix.BPF_RET | unix.BPF_K

		offNR    = 0  // seccomp_data.nr
		offArch  = 4  // seccomp_data.arch
		offArg0L = 16 // low 32 bits of seccomp_data.args[0] (little-endian)
	)
	var prog []unix.SockFilter
	stmt := func(code uint16, k uint32) { prog = append(prog, unix.SockFilter{Code: code, K: k}) }
	jump := func(code uint16, k uint32, jt, jf uint8) {
		prog = append(prog, unix.SockFilter{Code: code, Jt: jt, Jf: jf, K: k})
	}

	stmt(ldW, offArch)
	jump(jeq, unix.AUDIT_ARCH_X86_64, 1, 0)
	stmt(ret, unix.SECCOMP_RET_KILL_PROCESS)
	stmt(ldW, offNR)
	for _, nr := range f.eperm {
		jump(jeq, nr, 0, 1)
		stmt(ret, unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM))
	}
	for _, nr := range f.enosys {
		jump(jeq, nr, 0, 1)
		stmt(ret, unix.SECCOMP_RET_ERRNO|uint32(unix.ENOSYS))
	}
	if f.noNewUserNS {
		jump(jeq, unix.SYS_CLONE, 0, 3) // not clone → skip to ALLOW
		stmt(ldW, offArg0L)
		jump(jset, unix.CLONE_NEWUSER, 0, 1)
		stmt(ret, unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM))
	}
	stmt(ret, unix.SECCOMP_RET_ALLOW)

	var buf bytes.Buffer
	for _, ins := range prog {
		binary.Write(&buf, binary.LittleEndian, ins) // Code u16, Jt u8, Jf u8, K u32
	}
	return buf.Bytes()
}
