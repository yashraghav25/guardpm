package cli

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
)

// runExec is the hidden `guardpm __exec -- CMD...` helper that runs INSIDE a
// sandbox, mounted read-only at sandbox.InsideSelf (spec D7). It replaces
// itself with CMD, so the script's exit code and signals are its own.
// Milestone M17 makes it apply Landlock first; it exists from M11 so the
// sandbox's process layout never changes.
func runExec(args []string, stdout, stderr io.Writer) int {
	if len(args) < 2 || args[0] != "--" {
		fmt.Fprintln(stderr, "guardpm __exec: internal helper; usage: guardpm __exec -- CMD [ARGS...]")
		return ExitEnvUsage
	}
	cmd := args[1:]
	path, err := exec.LookPath(cmd[0])
	if err != nil {
		fmt.Fprintf(stderr, "guardpm __exec: %v\n", err)
		return 127 // the shell's "command not found"
	}
	err = syscall.Exec(path, cmd, os.Environ())
	// Exec only returns on failure; 126 is the shell's "found but couldn't run".
	fmt.Fprintf(stderr, "guardpm __exec: running %s: %v\n", path, err)
	return 126
}
