//go:build linux

package decoy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"sync"

	"golang.org/x/sys/unix"
)

// watchMask: opens only. Reading needs an open, and the kernel queues the
// event inside the open() call itself. IN_ONLYDIR and IN_DONT_FOLLOW: only
// the real folders guardpm planted.
const watchMask = unix.IN_OPEN | unix.IN_ONLYDIR | unix.IN_DONT_FOLLOW

// Watcher watches decoy homes from the host with inotify (spec D10, M22).
// The homes are bind-mounted into the sandboxes, so every open from inside
// one is seen here, from any tool (M2 P6), and nothing in a sandbox can
// hide it or reach the watcher.
type Watcher struct {
	*tally
	fd           int // inotify, non-blocking
	stopR, stopW int // a pipe: closing stopW wakes the loop to stop
	dirs         map[int32]watchedDir
	buf          []byte
	done         chan struct{}
	once         sync.Once
}

type watchedDir struct{ owner, rel string }

// Watch starts watching every decoy of homes (by owner). alarm is called,
// from the watcher's own goroutine, as soon as a hard-block decoy is opened
// or the watcher can't vouch for every read any more: the kill switch. It
// may be called more than once.
func Watch(homes map[string]Home, alarm func()) (*Watcher, error) {
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("decoy watcher: %w", err)
	}
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("decoy watcher: %w", err)
	}
	w := &Watcher{
		tally: newTally(homes, alarm),
		fd:    fd, stopR: p[0], stopW: p[1],
		dirs: map[int32]watchedDir{},
		// Room for many events: each is 16 bytes plus a short name.
		buf:  make([]byte, 64<<10),
		done: make(chan struct{}),
	}
	owners := make([]string, 0, len(homes))
	for owner := range homes {
		owners = append(owners, owner)
	}
	sort.Strings(owners)
	for _, owner := range owners {
		for _, d := range dirs(homes[owner]) {
			p := filepath.Join(homes[owner].Dir, d)
			wd, err := unix.InotifyAddWatch(fd, p, watchMask)
			if err == nil {
				if _, dup := w.dirs[int32(wd)]; dup {
					err = errors.New("watched twice") // two homes sharing a folder
				}
			}
			if err != nil {
				w.close()
				return nil, fmt.Errorf("decoy watcher: watching %s: %w", p, err)
			}
			w.dirs[int32(wd)] = watchedDir{owner: owner, rel: d}
		}
	}
	go w.loop()
	return w, nil
}

// loop reads events as they arrive, so that a hard block raises the alarm
// at once. It never needs to see the last ones: Stop reads those.
func (w *Watcher) loop() {
	defer close(w.done)
	fds := []unix.PollFd{{Fd: int32(w.fd), Events: unix.POLLIN}, {Fd: int32(w.stopR), Events: unix.POLLIN}}
	for {
		_, err := unix.Poll(fds, -1)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			w.fail(fmt.Errorf("waiting for events: %w", err))
			return
		}
		if fds[1].Revents != 0 {
			return // Stop reads whatever is still queued
		}
		w.read()
	}
}

// Stop stops watching and returns every touch, in the order first seen, and
// an error if the watcher couldn't vouch for every read.
//
// The M22 review focus: call it once the sandboxes are gone. Everything
// that opened a decoy before then has its event in the queue already (the
// kernel queues it inside the open() call), so the final read below counts
// it, even if npm exited before the loop woke up.
func (w *Watcher) Stop() ([]Touch, error) {
	w.once.Do(func() {
		unix.Close(w.stopW) // wakes the loop (POLLHUP)
		<-w.done
		w.read()
		unix.Close(w.stopR)
		unix.Close(w.fd)
	})
	return w.touches, w.err
}

func (w *Watcher) close() {
	unix.Close(w.stopW)
	unix.Close(w.stopR)
	unix.Close(w.fd)
}

// read takes every event queued now, without waiting for more.
func (w *Watcher) read() {
	for {
		n, err := unix.Read(w.fd, w.buf)
		switch {
		case err == unix.EINTR:
			continue
		case err == unix.EAGAIN:
			return
		case err != nil:
			w.fail(fmt.Errorf("reading events: %w", err))
			return
		case n <= 0:
			return
		}
		w.parse(w.buf[:n])
	}
}

// parse handles a buffer of inotify events: struct inotify_event { int wd;
// uint32 mask, cookie, len; char name[len]; } in native byte order.
func (w *Watcher) parse(b []byte) {
	for len(b) >= unix.SizeofInotifyEvent {
		wd := int32(binary.NativeEndian.Uint32(b[0:4]))
		mask := binary.NativeEndian.Uint32(b[4:8])
		n := int(binary.NativeEndian.Uint32(b[12:16]))
		if unix.SizeofInotifyEvent+n > len(b) {
			w.fail(errors.New("a truncated event"))
			return
		}
		name := cstring(b[unix.SizeofInotifyEvent : unix.SizeofInotifyEvent+n])
		b = b[unix.SizeofInotifyEvent+n:]

		d, known := w.dirs[wd]
		switch {
		case mask&unix.IN_Q_OVERFLOW != 0:
			// Events were dropped, so a read may be missing: fail closed.
			w.fail(errors.New("too many events at once (the inotify queue overflowed), so some reads may be missing"))
		case mask&unix.IN_IGNORED != 0:
			// The folder is gone (deleted, or unmounted): its reads can't
			// be seen any more.
			w.fail(fmt.Errorf("the decoy folder %s of %s was removed", Touch{Rel: d.rel}.Path(), d.owner))
		case mask&unix.IN_OPEN != 0 && known:
			w.opened(d.owner, d.rel, name, mask&unix.IN_ISDIR != 0)
		}
	}
}

// cstring is a NUL-padded name.
func cstring(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
