package cli

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"syscall"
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
	if err := cmd.Run(); err != nil {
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
