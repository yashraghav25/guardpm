package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"sync"
	"syscall"

	"github.com/yashraghav25/guardpm/internal/watch"
)

// runForward is the hidden helper that gives a sandbox its only way to the
// network (spec D8, milestone M19):
//
//	guardpm __forward --socket PATH --listen 127.0.0.1:PORT -- CMD [ARGS...]
//
// It listens on a loopback port inside the sandbox's own network namespace
// (nothing else can reach it, so the port can be fixed), starts CMD as its
// child, and passes every connection to that port on to the proxy's Unix
// socket PATH: the one socket mounted into this sandbox. The proxy decides
// what's allowed; this only carries bytes. It exits with CMD's exit code.
//
// It runs before __exec applies Landlock, as CMD's parent, so the script
// can't change it (Landlock also keeps a restricted process from tracing an
// unrestricted one).
func runForward(args []string, stdout, stderr io.Writer) int {
	usage := func(msg string) int {
		fmt.Fprintf(stderr, "guardpm __forward: %s (internal helper; usage: guardpm __forward --socket PATH --listen ADDR -- CMD [ARGS...])\n", msg)
		return ExitEnvUsage
	}
	var socket, listen string
	reportFD := -1
	i := 0
	for ; i < len(args) && args[i] != "--"; i++ {
		if i+1 >= len(args) || args[i+1] == "--" {
			return usage(args[i] + " needs a value")
		}
		switch args[i] {
		case "--socket":
			socket = args[i+1]
		case "--listen":
			listen = args[i+1]
		case "--report-fd":
			fd, err := strconv.Atoi(args[i+1])
			if err != nil {
				return usage("--report-fd needs a number")
			}
			reportFD = fd
			syscall.CloseOnExec(fd) // the script must not write its own report
		default:
			return usage(fmt.Sprintf("unknown argument %q", args[i]))
		}
		i++
	}
	if socket == "" || listen == "" {
		return usage("--socket and --listen are required")
	}
	if i >= len(args)-1 {
		return usage("no command")
	}
	if host, _, err := net.SplitHostPort(listen); err != nil || !net.ParseIP(host).IsLoopback() {
		return usage(fmt.Sprintf("--listen %q must be a loopback address", listen))
	}
	cmdArgs := args[i+1:]

	l, err := net.Listen("tcp", listen)
	if err != nil {
		fmt.Fprintf(stderr, "guardpm __forward: %v\n", err)
		return 126
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go relay(c, socket)
		}
	}()

	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	run := cmd.Run
	if reportFD >= 0 {
		run = func() error { return runWatched(cmd, os.NewFile(uintptr(reportFD), "report"), stderr) }
	}
	if err := run(); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			fmt.Fprintf(stderr, "guardpm __forward: running %s: %v\n", cmdArgs[0], err)
			return 127
		}
		if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal()) // as a shell reports it
		}
		return exitErr.ExitCode()
	}
	return 0
}

// runWatched runs cmd (guardpm __exec) and writes what its script is refused
// to report, one JSON watch.Event a line, as it happens: the sandbox may be
// killed at any time.
func runWatched(cmd *exec.Cmd, report *os.File, stderr io.Writer) error {
	defer report.Close()
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return cmd.Run()
	}
	syscall.CloseOnExec(pair[0])
	syscall.CloseOnExec(pair[1])
	theirs := os.NewFile(uintptr(pair[1]), "watch")
	var execRules, writeRules []string
	for i := 2; i+1 < len(cmd.Args) && cmd.Args[i] != "--"; i += 2 {
		if cmd.Args[i] == "--exec" {
			execRules = append(execRules, cmd.Args[i+1])
		} else {
			writeRules = append(writeRules, cmd.Args[i+1])
		}
	}
	cmd.ExtraFiles = []*os.File{theirs}
	cmd.Args = slices.Insert(cmd.Args, 2, "--watch-fd", "3")
	if err := cmd.Start(); err != nil {
		return err
	}
	theirs.Close()
	var mu sync.Mutex
	enc := json.NewEncoder(report)
	add := func(e watch.Event) {
		mu.Lock()
		defer mu.Unlock()
		enc.Encode(e)
	}
	go func() {
		defer syscall.Close(pair[0])
		watch.Supervise(pair[0], execRules, writeRules, add)
	}()
	err = cmd.Wait()
	for _, p := range watch.Leftovers() {
		add(watch.Event{Kind: watch.Left, What: p})
	}
	return err
}

// relay passes one connection's bytes to the proxy socket and back.
func relay(c net.Conn, socket string) {
	defer c.Close()
	up, err := net.Dial("unix", socket)
	if err != nil {
		// No proxy: the client sees the connection close.
		return
	}
	defer up.Close()
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go cp(up, c)
	go cp(c, up)
	<-done
	<-done
}
