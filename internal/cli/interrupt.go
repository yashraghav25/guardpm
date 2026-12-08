package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	pipeline "github.com/yashraghav25/guardpm/internal/run"
)

// exit is os.Exit; tests replace it.
var exit = os.Exit

// interruptible is the M27 review focus: what Ctrl-C and SIGTERM do to a
// run. The returned context ends at the first one, with a
// pipeline.Interruption as its cause: the run stops everything it started
// (the sandboxes, npm, the project's own scripts), removes its run folder,
// writes nothing, and exits 128+signal. Without this, the signal would kill
// guardpm at once, before any of that.
//
// A second signal means "now": guardpm exits at once, and its run folder
// may stay behind. stop undoes it all; call it when the run is over.
func interruptible(stderr io.Writer, cmd string) (ctx context.Context, stop func()) {
	ctx, cancel := context.WithCancelCause(context.Background())
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		var first os.Signal
		select {
		case first = <-signals:
		case <-done:
			return
		}
		why := pipeline.Interruption{Signal: first}
		fmt.Fprintf(stderr, "\nguardpm %s: %v: stopping everything it started, then cleaning up (once more to quit at once)\n", cmd, why)
		cancel(why)
		select {
		case second := <-signals:
			fmt.Fprintf(stderr, "guardpm %s: quitting at once; its run folder may be left behind in %s\n", cmd, os.TempDir())
			exit(pipeline.Interruption{Signal: second}.ExitCode())
		case <-done:
		}
	}()
	return ctx, func() {
		signal.Stop(signals)
		close(done)
		cancel(nil)
	}
}
