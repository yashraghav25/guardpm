package main

import (
	"bytes"
	"fmt"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// watcher is a minimal non-blocking inotify reader: the stand-in for guardpm's
// decoy watcher, which observes decoy files from the HOST side.
type watcher struct {
	fd  int
	wds map[int32]string
}

func newWatcher() (*watcher, error) {
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		return nil, err
	}
	return &watcher{fd: fd, wds: map[int32]string{}}, nil
}

func (w *watcher) add(path string, mask uint32) error {
	wd, err := unix.InotifyAddWatch(w.fd, path, mask)
	if err != nil {
		return fmt.Errorf("watch %s: %w", path, err)
	}
	w.wds[int32(wd)] = path
	return nil
}

func (w *watcher) close() { unix.Close(w.fd) }

// drain returns every queued event as "watched-name[/child]:MASK|MASK".
func (w *watcher) drain() []string {
	var out []string
	buf := make([]byte, 64*1024)
	for {
		n, err := unix.Read(w.fd, buf)
		if err != nil || n <= 0 {
			return out
		}
		for off := 0; off+unix.SizeofInotifyEvent <= n; {
			ev := (*unix.InotifyEvent)(unsafe.Pointer(&buf[off]))
			name := filepath.Base(w.wds[ev.Wd])
			if ev.Len > 0 {
				child := bytes.TrimRight(buf[off+unix.SizeofInotifyEvent:off+unix.SizeofInotifyEvent+int(ev.Len)], "\x00")
				name += "/" + string(child)
			}
			out = append(out, name+":"+maskNames(ev.Mask))
			off += unix.SizeofInotifyEvent + int(ev.Len)
		}
	}
}

func maskNames(m uint32) string {
	names := []struct {
		bit  uint32
		name string
	}{
		{unix.IN_ACCESS, "ACCESS"}, {unix.IN_OPEN, "OPEN"}, {unix.IN_CLOSE_NOWRITE, "CLOSE_NOWRITE"},
		{unix.IN_CLOSE_WRITE, "CLOSE_WRITE"}, {unix.IN_ATTRIB, "ATTRIB"}, {unix.IN_MODIFY, "MODIFY"},
		{unix.IN_ISDIR, "ISDIR"},
	}
	var parts []string
	for _, n := range names {
		if m&n.bit != 0 {
			parts = append(parts, n.name)
		}
	}
	if len(parts) == 0 {
		return fmt.Sprintf("0x%x", m)
	}
	return strings.Join(parts, "|")
}
