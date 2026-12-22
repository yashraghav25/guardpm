// Package watch sees what an install script is refused even when the script
// hides the error: the kernel reports every program it starts and every file
// it opens for writing, through a seccomp user notification.
//
// It only reports. Every call goes on unchanged, and Landlock and the
// sandbox's mounts decide it, so a script that fools the watcher (by changing
// the path after it's read, or with io_uring) gains nothing but silence.
package watch

import (
	"os"
	"path/filepath"
	"strings"
)

// Kinds of Event.
const (
	Exec  = "exec"  // it tried to run a program it isn't allowed to
	Write = "write" // it tried to write a file it isn't allowed to
	Left  = "left"  // it left a process running when it ended
)

// Event is something the script was refused.
type Event struct {
	Kind string `json:"kind"`
	What string `json:"what"` // a path, or the process's command line
}

// maxEvents bounds a report: a script can try any number of paths.
const maxEvents = 100

type recorder struct {
	exec, write []string // what's allowed: files, or folders with all in them
	seen        map[Event]bool
	report      func(Event)
}

func (r *recorder) add(e Event) {
	if r.seen[e] || len(r.seen) >= maxEvents {
		return
	}
	r.seen[e] = true
	r.report(e)
}

func (r *recorder) tried(kind, path string) {
	switch kind {
	case Exec:
		real, err := filepath.EvalSymlinks(path)
		if err != nil {
			return // a shell trying each folder of its PATH
		}
		if fi, err := os.Stat(real); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 || covered(r.exec, real) {
			return
		}
		r.add(Event{Exec, real})
	case Write:
		real := resolve(path)
		if r.mayWrite(real) || under(real, "/dev") || under(real, "/proc") || strings.Contains(real, "/__pycache__/") {
			return
		}
		r.add(Event{Write, real})
	}
}

// mayWrite: a rule covers p. In a project under /tmp only the package's own
// folder does, since the /tmp rule is for the sandbox's private one.
func (r *recorder) mayWrite(p string) bool {
	for _, rule := range r.write {
		if project, _, ok := strings.Cut(rule, "/node_modules/"); ok && under(p, project) {
			return under(p, rule)
		}
	}
	return covered(r.write, p)
}

// resolve follows the symlinks in the part of path that exists.
func resolve(path string) string {
	path = filepath.Clean(path)
	rest := ""
	for p := path; ; p = filepath.Dir(p) {
		if real, err := filepath.EvalSymlinks(p); err == nil {
			return filepath.Join(real, rest)
		}
		if p == filepath.Dir(p) {
			return path
		}
		rest = filepath.Join(filepath.Base(p), rest)
	}
}

func covered(allowed []string, p string) bool {
	for _, a := range allowed {
		if under(p, a) {
			return true
		}
	}
	return false
}

func under(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }
