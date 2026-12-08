// Package cli parses guardpm's command line, dispatches to commands, and maps
// every outcome to one of the exit codes defined in spec D12.
package cli

import (
	"fmt"
	"io"
	"runtime/debug"
	"strings"
)

// Exit codes (spec D12). Every path through Run ends in exactly one of these.
const (
	ExitOK       = 0 // success
	ExitBlocked  = 1 // violation, needs approval, routing mismatch, or a policy change under --frozen-policy
	ExitEnvUsage = 2 // environment or usage error
	ExitInternal = 3 // a bug in guardpm
)

// command is one user-facing subcommand. run receives the arguments after the
// command name and returns an exit code.
type command struct {
	name    string
	summary string
	run     func(args []string, stdout, stderr io.Writer) int
}

// commands lists the implemented subcommands in the order help shows them.
// A later milestone adds install here.
var commands = []command{
	{name: "ci", summary: "Install from the lockfile, each install script in its own sandbox", run: runCI},
	{name: "install", summary: "Add packages (no code runs as npm adds them), then run every install script as ci does", run: runInstall},
	{name: "approve", summary: "Grant a package permissions and pin its installed versions", run: runApprove},
	{name: "doctor", summary: "Check whether this machine can run guardpm's sandboxes", run: runDoctor},
	{name: "setup", summary: "Once, with sudo: let bubblewrap create user namespaces where Ubuntu 23.10+ restricts them", run: runSetup},
	{name: "version", summary: "Print the version", run: runVersion},
}

// Run executes guardpm with args (excluding the program name) and returns the
// process exit code. A panic anywhere below is reported as an internal error
// (exit 3) rather than crashing with Go's default exit code 2, which would
// collide with "environment or usage error".
func Run(args []string, stdout, stderr io.Writer) (code int) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(stderr, "guardpm: internal error: %v\n\n%s\nPlease report this at https://github.com/yashraghav25/guardpm/issues\n", r, debug.Stack())
			code = ExitInternal
		}
	}()

	if len(args) == 0 {
		writeUsage(stderr)
		return ExitEnvUsage
	}
	name, rest := args[0], args[1:]
	switch name {
	case "help", "-h", "--help":
		writeUsage(stdout)
		return ExitOK
	case "__exec": // hidden: runs inside sandboxes, never listed in help
		return runExec(rest, stdout, stderr)
	case "__shim": // hidden: npm's script shell inside the outer sandbox
		return runShim(rest, stdout, stderr)
	case "__forward": // hidden: a sandbox's loopback port to its proxy socket
		return runForward(rest, stdout, stderr)
	}
	for _, c := range commands {
		if c.name == name {
			return c.run(rest, stdout, stderr)
		}
	}
	fmt.Fprintf(stderr, "guardpm: unknown command %q\n\n", name)
	writeUsage(stderr)
	return ExitEnvUsage
}

func writeUsage(w io.Writer) {
	var b strings.Builder
	b.WriteString("guardpm runs npm install-time scripts inside per-package sandboxes.\n\n")
	b.WriteString("Usage:\n  guardpm <command> [arguments]\n\nCommands:\n")
	for _, c := range commands {
		fmt.Fprintf(&b, "  %-9s %s\n", c.name, c.summary)
	}
	fmt.Fprintf(&b, "  %-9s %s\n", "help", "Show this help")
	io.WriteString(w, b.String())
}
