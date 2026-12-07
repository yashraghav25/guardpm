// Command guardpm runs npm install-time scripts inside per-package sandboxes,
// with permissions recorded in a committed policy file. See docs/spec.md.
package main

import (
	"os"

	"github.com/yashraghav25/guardpm/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
