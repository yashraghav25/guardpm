//go:build linux

package watch

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// seccomp_notif and seccomp_notif_resp, from linux/seccomp.h.
type notification struct {
	id    uint64
	pid   uint32
	flags uint32
	nr    int32
	arch  uint32
	ip    uint64
	args  [6]uint64
}

type response struct {
	id    uint64
	val   int64
	err   int32
	flags uint32
}

const (
	setModeFilter   = 1
	flagNewListener = 1 << 3
	retAllow        = 0x7fff0000
	retNotify       = 0x7fc00000
	flagContinue    = 1
	ioctlReceive    = 0xc0502100
	ioctlSend       = 0xc0182101
)

// filter notifies about program starts, and opens that can write. Other
// opens are far too many to stop at.
func filter() []unix.SockFilter {
	stmt := func(code uint16, k uint32) unix.SockFilter { return unix.SockFilter{Code: code, K: k} }
	jump := func(code uint16, k uint32, yes, no uint8) unix.SockFilter {
		return unix.SockFilter{Code: code, K: k, Jt: yes, Jf: no}
	}
	const load, jeq, jset, ret = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K,
		unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, unix.BPF_RET | unix.BPF_K
	f := []unix.SockFilter{stmt(load, 4), jump(jeq, auditArch, 1, 0), stmt(ret, retAllow), stmt(load, 0)}
	for _, nr := range append([]uint32{unix.SYS_EXECVE, unix.SYS_EXECVEAT, unix.SYS_OPENAT2}, otherAlways...) {
		f = append(f, jump(jeq, nr, 0, 1), stmt(ret, retNotify))
	}
	for nr, flagsArg := range openCalls {
		f = append(f, jump(jeq, nr, 0, 4), stmt(load, 16+8*flagsArg),
			jump(jset, unix.O_WRONLY|unix.O_RDWR|unix.O_CREAT, 0, 1), stmt(ret, retNotify), stmt(ret, retAllow))
	}
	return append(f, stmt(ret, retAllow))
}

// Install puts the filter on the calling thread, which must be locked and
// about to exec, and sends its notifications to the Supervisor holding the
// other end of socket.
func Install(socket int) error {
	f := filter()
	prog := unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	fd, _, errno := unix.Syscall(unix.SYS_SECCOMP, setModeFilter, flagNewListener, uintptr(unsafe.Pointer(&prog)))
	if errno != 0 {
		return errno
	}
	defer unix.Close(int(fd))
	return unix.Sendmsg(socket, []byte{0}, unix.UnixRights(int(fd)), nil, 0)
}

// Supervise receives the filter's notifications from socket, until the
// script and everything it started have ended, and reports what isn't
// covered by exec and write.
func Supervise(socket int, exec, write []string, report func(Event)) error {
	oob := make([]byte, unix.CmsgSpace(4))
	_, n, _, _, err := unix.Recvmsg(socket, make([]byte, 1), oob, unix.MSG_CMSG_CLOEXEC)
	if err != nil {
		return err
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:n])
	if err != nil || len(msgs) == 0 {
		return errors.New("the script's process sent no listener")
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil {
		return err
	}
	listener := fds[0]
	defer unix.Close(listener)
	r := &recorder{exec: exec, write: write, seen: map[Event]bool{}, report: report}
	for {
		p := []unix.PollFd{{Fd: int32(listener), Events: unix.POLLIN}}
		if _, err := unix.Poll(p, -1); err == unix.EINTR {
			continue
		} else if err != nil {
			return err
		}
		if p[0].Revents&unix.POLLIN == 0 {
			return nil // POLLHUP: nobody has the filter any more
		}
		var req notification
		if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(listener), ioctlReceive, uintptr(unsafe.Pointer(&req))); errno != 0 {
			if errno == unix.EINTR || errno == unix.ENOENT {
				continue // the caller was interrupted, or is gone
			}
			return errno
		}
		if kind, path, ok := request(req); ok {
			r.tried(kind, path)
		}
		resp := response{id: req.id, flags: flagContinue}
		unix.Syscall(unix.SYS_IOCTL, uintptr(listener), ioctlSend, uintptr(unsafe.Pointer(&resp)))
	}
}

// request is what a notified call asks for, with an absolute path.
func request(n notification) (kind, path string, ok bool) {
	kind = Write
	dir, at := int32(unix.AT_FDCWD), n.args[0]
	switch uint32(n.nr) {
	case unix.SYS_EXECVE:
		kind = Exec
	case unix.SYS_EXECVEAT:
		kind, dir, at = Exec, int32(n.args[0]), n.args[1]
	case unix.SYS_OPENAT:
		dir, at = int32(n.args[0]), n.args[1]
	case unix.SYS_OPENAT2:
		dir, at = int32(n.args[0]), n.args[1]
		flags := readMemory(n.pid, n.args[2], 1)
		if len(flags) == 0 || flags[0]&(unix.O_WRONLY|unix.O_RDWR|unix.O_CREAT) == 0 {
			return "", "", false
		}
	}
	name, _, found := bytes.Cut(readMemory(n.pid, at, unix.PathMax), []byte{0})
	if !found {
		return "", "", false
	}
	path = string(name)
	if !filepath.IsAbs(path) {
		link := fmt.Sprintf("/proc/%d/cwd", n.pid)
		if dir != unix.AT_FDCWD {
			link = fmt.Sprintf("/proc/%d/fd/%d", n.pid, dir)
		}
		base, err := os.Readlink(link)
		if err != nil {
			return "", "", false
		}
		path = filepath.Join(base, path)
	}
	return kind, path, true
}

// readMemory reads up to size bytes, a page at a time: the next page may not
// be mapped.
func readMemory(pid uint32, at uint64, size int) []byte {
	var out []byte
	for len(out) < size {
		n := min(size-len(out), 4096-int(at%4096))
		b := make([]byte, n)
		local := []unix.Iovec{{Base: &b[0]}}
		local[0].SetLen(n)
		got, err := unix.ProcessVMReadv(int(pid), local, []unix.RemoteIovec{{Base: uintptr(at), Len: n}}, 0)
		if err != nil || got <= 0 {
			break
		}
		out = append(out, b[:got]...)
		if bytes.IndexByte(b[:got], 0) >= 0 {
			break
		}
		at += uint64(got)
	}
	return out
}

// Leftovers are the command lines of the processes still running in this
// PID namespace, other than its init and this one. A short wait lets those
// that are just ending go.
func Leftovers() []string {
	var out []string
	for range 5 {
		if out = running(); len(out) == 0 {
			return nil
		}
		time.Sleep(60 * time.Millisecond)
	}
	return out
}

func running() []string {
	entries, _ := os.ReadDir("/proc")
	var out []string
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == 1 || pid == os.Getpid() {
			continue
		}
		cmdline, err := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		if err != nil || len(cmdline) == 0 { // gone, or a zombie
			continue
		}
		out = append(out, strings.TrimSpace(strings.ReplaceAll(string(cmdline), "\x00", " ")))
	}
	return out
}
