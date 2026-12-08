package cli

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"

	"github.com/yashraghav25/guardpm/internal/landlock"
)

// runExec is the hidden helper that runs INSIDE an inner sandbox, mounted
// read-only at sandbox.InsideSelf (spec D7):
//
//	guardpm __exec --exec PATH... [--write PATH...] -- CMD [ARGS...]
//
// It restricts itself with Landlock to exactly those rules (M17), then
// replaces itself with CMD, which inherits the restriction; so the script's
// exit code and signals are its own. Anything that goes wrong before CMD
// starts fails closed: the script doesn't run.
func runExec(args []string, stdout, stderr io.Writer) int {
	usage := func(msg string) int {
		fmt.Fprintf(stderr, "guardpm __exec: %s (internal helper; usage: guardpm __exec --exec PATH... [--write PATH...] -- CMD [ARGS...])\n", msg)
		return ExitEnvUsage
	}
	var rules landlock.Rules
	i := 0
	for ; i < len(args) && args[i] != "--"; i++ {
		switch args[i] {
		case "--exec", "--write":
			if i+1 >= len(args) || args[i+1] == "--" {
				return usage(args[i] + " needs a path")
			}
			if args[i] == "--exec" {
				rules.Exec = append(rules.Exec, args[i+1])
			} else {
				rules.Write = append(rules.Write, args[i+1])
			}
			i++
		default:
			return usage(fmt.Sprintf("unknown argument %q", args[i]))
		}
	}
	if i >= len(args)-1 {
		return usage("no command")
	}
	if len(rules.Exec) == 0 {
		return usage("no --exec rule: refusing to run a script without restricting it")
	}
	cmd := args[i+1:]
	path, err := exec.LookPath(cmd[0])
	if err != nil {
		fmt.Fprintf(stderr, "guardpm __exec: %v\n", err)
		return 127 // the shell's "command not found"
	}
	if _, err := landlock.Restrict(rules); err != nil {
		fmt.Fprintf(stderr, "guardpm __exec: couldn't restrict the script with Landlock, so it wasn't run: %v\n", err)
		return 126
	}
	// Same goroutine, same locked thread as Restrict: the new program
	// inherits the Landlock domain.
	err = syscall.Exec(path, cmd, os.Environ())
	// Exec only returns on failure; 126 is the shell's "found but couldn't run".
	fmt.Fprintf(stderr, "guardpm __exec: running %s: %v\n", path, err)
	return 126
}
