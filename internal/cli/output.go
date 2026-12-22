package cli

import (
	"os"
	"strings"
	"sync"

	"github.com/yashraghav25/guardpm/internal/allow"
	"github.com/yashraghav25/guardpm/internal/runplan"
)

// outputLog keeps the end of one package's script output in the run folder,
// for the report (spec D12, M25): stdout and stderr as they come, in two
// files of at most runplan.OutputSegment bytes (the current one and
// ".1"), so the newest output is always there, even if the sandbox is
// killed mid-script, and a script can't fill the disk.
type outputLog struct {
	mu   sync.Mutex
	path string
	f    *os.File
	size int64
}

// openOutputLog opens path for appending, or returns nil: the report then
// has no output for it, and the script runs all the same.
func openOutputLog(path string) *outputLog {
	if path == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil
	}
	return &outputLog{path: path, f: f, size: fi.Size()}
}

// Write never fails: the script's own output must not suffer.
func (o *outputLog) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.f == nil {
		return len(p), nil
	}
	b := p
	if len(b) > runplan.OutputSegment {
		b = b[len(b)-runplan.OutputSegment:]
	}
	if o.size > 0 && o.size+int64(len(b)) > runplan.OutputSegment {
		o.f.Close()
		o.f = nil
		if os.Rename(o.path, o.path+".1") != nil {
			return len(p), nil
		}
		f, err := os.OpenFile(o.path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|os.O_APPEND, 0o600)
		if err != nil {
			return len(p), nil
		}
		o.f, o.size = f, 0
	}
	n, _ := o.f.Write(b)
	o.size += int64(n)
	return len(p), nil
}

func (o *outputLog) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.f == nil {
		return nil
	}
	err := o.f.Close()
	o.f = nil
	return err
}

// firstLine is a script's first line, for the output's header.
func firstLine(script string) string {
	s, _, _ := strings.Cut(strings.TrimSpace(script), "\n")
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}

// grantFlag is the `guardpm approve` flag that allows running a program of
// this kind, or "" if none does (the report's suggestion, M25).
func grantFlag(k allow.Kind, program string) string {
	switch k {
	case allow.OwnFile:
		return "--exec-own"
	case allow.DepFile:
		return "--exec-deps"
	case allow.BuildTool:
		return "--build-tools"
	case allow.Program:
		return "--allow-program " + program
	}
	return ""
}
