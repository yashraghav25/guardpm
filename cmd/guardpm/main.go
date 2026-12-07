// Command guardpm runs npm install-time scripts inside per-package sandboxes,
// with permissions recorded in a committed policy file. See docs/spec.md.
package main

import (
	"os"
	"path/filepath"

	"github.com/yashraghav25/guardpm/internal/cli"
	"github.com/yashraghav25/guardpm/internal/sandbox"
)

func main() {
	args := os.Args[1:]
	// Inside the outer sandbox, npm's script shell is a symlink to this
	// binary named guardpm-shim, and npm calls it as `guardpm-shim -c
	// <script>` with no room for a subcommand.
	if filepath.Base(os.Args[0]) == sandbox.ShimName {
		args = append([]string{"__shim"}, args...)
	}
	os.Exit(cli.Run(args, os.Stdout, os.Stderr))
}
