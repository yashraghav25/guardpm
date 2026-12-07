package cli

import (
	"fmt"
	"io"

	"github.com/yashraghav25/guardpm/internal/doctor"
)

// newDoctorHost is swapped out in tests.
var newDoctorHost = doctor.NewHost

func runDoctor(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintln(stderr, "guardpm doctor: takes no arguments")
		return ExitEnvUsage
	}
	rep := doctor.Check(newDoctorHost())
	doctor.Render(stdout, rep)
	if rep.Failed() {
		return ExitEnvUsage
	}
	return ExitOK
}
