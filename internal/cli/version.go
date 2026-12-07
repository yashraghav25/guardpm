package cli

import (
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
)

// version is "dev" for local builds. Release builds set it with:
//
//	go build -ldflags "-X github.com/yashraghav25/guardpm/internal/cli.version=v0.1.0" ./cmd/guardpm
var version = "dev"

// buildFacts is everything `guardpm version` reports. It is a plain value so
// the formatting can be tested without depending on how the test was built.
type buildFacts struct {
	Version   string
	Revision  string // git commit, embedded by the Go toolchain when built from a checkout
	Modified  bool   // the checkout had uncommitted changes
	GoVersion string
	Platform  string
}

func readBuildFacts() buildFacts {
	f := buildFacts{
		Version:   version,
		GoVersion: runtime.Version(),
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				f.Revision = s.Value
			case "vcs.modified":
				f.Modified = s.Value == "true"
			}
		}
	}
	return f
}

// String renders e.g. "guardpm dev (commit 6be336c1a2b3, modified) go1.27.4 linux/amd64".
func (f buildFacts) String() string {
	s := "guardpm " + f.Version
	if f.Revision != "" {
		rev := f.Revision
		if len(rev) > 12 {
			rev = rev[:12]
		}
		s += " (commit " + rev
		if f.Modified {
			s += ", modified"
		}
		s += ")"
	}
	return s + " " + f.GoVersion + " " + f.Platform
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintln(stderr, "guardpm version: takes no arguments")
		return ExitEnvUsage
	}
	fmt.Fprintln(stdout, readBuildFacts())
	return ExitOK
}
