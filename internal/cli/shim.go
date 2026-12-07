package cli

import (
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/yashraghav25/guardpm/internal/sandbox"
)

// runShim is the script shell npm is given inside the outer sandbox
// (`npm rebuild --script-shell=<shim>`, spec D3/D7). npm runs every install
// script as `<shim> -c <script>`, in the script's package folder.
//
// Milestone M12: pass-through. It checks the call has exactly npm's shape,
// defers the project's own scripts (npm rebuild runs them mixed in with the
// dependencies'; guardpm runs them afterwards, M24), and runs everything else
// with /bin/sh, still inside the outer sandbox. M13 replaces the last step
// with a per-package inner sandbox.
func runShim(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 || args[0] != "-c" {
		fmt.Fprintf(stderr, "guardpm shim: refusing to run: npm calls its script shell as `-c <script>`, but got %q\n", args)
		return ExitEnvUsage
	}
	project := os.Getenv(sandbox.ProjectEnv)
	if project == "" {
		fmt.Fprintf(stderr, "guardpm shim: refusing to run outside guardpm's outer sandbox (%s isn't set)\n", sandbox.ProjectEnv)
		return ExitEnvUsage
	}
	wd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(stderr, "guardpm shim: %v\n", err)
		return ExitEnvUsage
	}
	if wd == project {
		fmt.Fprintf(stderr, "guardpm: deferring your project's own %q script: it runs after the dependencies (milestone M24)\n",
			os.Getenv("npm_lifecycle_event"))
		return ExitOK
	}
	err = syscall.Exec("/bin/sh", []string{"sh", "-c", args[1]}, os.Environ())
	// Exec only returns on failure.
	fmt.Fprintf(stderr, "guardpm shim: running /bin/sh: %v\n", err)
	return 126
}
