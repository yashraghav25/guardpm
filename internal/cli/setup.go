package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/yashraghav25/guardpm/internal/setup"
)

// newSetupSystem is swapped out in tests.
var newSetupSystem = setup.NewSystem

func runSetup(args []string, stdout, stderr io.Writer) int {
	var opt setup.Options
	for _, a := range args {
		switch a {
		case "--uninstall":
			opt.Uninstall = true
		default:
			fmt.Fprintf(stderr, "guardpm setup: unknown argument %q (usage: sudo guardpm setup [--uninstall])\n", a)
			return ExitEnvUsage
		}
	}
	if err := setup.Run(newSetupSystem(), opt, stdout); err != nil {
		fmt.Fprintf(stderr, "guardpm setup: %s\n", strings.TrimRight(err.Error(), "\n"))
		return ExitEnvUsage
	}
	return ExitOK
}
