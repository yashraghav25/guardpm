// Command sbxprobe is the M2 spike harness. It checks, on the machine it runs
// on, that the sandbox building blocks the guardpm spec relies on work
// together: nested bubblewrap, Landlock, seccomp, Unix-socket forwarding,
// inotify on decoy files, PID-namespace teardown, and start-up cost.
//
// The same binary plays two roles:
//   - on the host, `run-all` orchestrates every probe and writes results;
//   - inside the sandboxes it is bind-mounted read-only and provides small
//     helpers (Landlock wrapper, loopback forwarder, syscall checks, timing).
//
// Throwaway evidence-gathering code (docs/milestones.md, M2). Product code
// never imports anything from spike/.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func usage() {
	fmt.Fprintln(os.Stderr, `usage: sbxprobe <command> [args]

host:
  run-all --work DIR --results DIR     run every probe, write results.json + summary.md

helpers used inside the sandboxes:
  landlock-abi                         print the kernel's Landlock ABI version
  landlock-exec --exec PATHS [--write PATHS] -- CMD...
                                       restrict exec (and optionally writes) with Landlock, then exec CMD
  forward --listen ADDR --sock PATH    forward loopback TCP connections to a Unix socket
  http-get URL                         GET a URL and print the body
  tcp-dial ADDR                        try a direct TCP connection
  try-syscalls                         report whether ptrace/keyctl/io_uring are reachable
  time-loop --n N -- CMD...            run CMD N times and print timing stats as JSON`)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "run-all":
		err = cmdRunAll(args)
	case "landlock-abi":
		var abi int
		if abi, err = landlockABI(); err == nil {
			fmt.Printf("abi=%d\n", abi)
		}
	case "landlock-exec":
		err = cmdLandlockExec(args)
	case "forward":
		err = cmdForward(args)
	case "http-get":
		err = cmdHTTPGet(args)
	case "tcp-dial":
		err = cmdTCPDial(args)
	case "try-syscalls":
		cmdTrySyscalls()
	case "time-loop":
		err = cmdTimeLoop(args)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "sbxprobe %s: %v\n", cmd, err)
		os.Exit(1)
	}
}

// ---- network helpers ---------------------------------------------------------

// cmdForward is the stand-in for guardpm's __forward: it listens on a loopback
// TCP port inside the sandbox and pipes every connection to a Unix socket that
// was bind-mounted in from the host.
func cmdForward(args []string) error {
	fs := flag.NewFlagSet("forward", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:18080", "loopback address to listen on")
	sock := fs.String("sock", "", "Unix socket to forward to")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			u, err := net.Dial("unix", *sock)
			if err != nil {
				fmt.Fprintf(os.Stderr, "forward: dial %s: %v\n", *sock, err)
				return
			}
			defer u.Close()
			go io.Copy(u, c)
			io.Copy(c, u)
		}()
	}
}

func cmdHTTPGet(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: http-get URL")
	}
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}
	resp, err := client.Get(args[0])
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	fmt.Print(string(body))
	return nil
}

func cmdTCPDial(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: tcp-dial ADDR")
	}
	c, err := net.DialTimeout("tcp", args[0], 2*time.Second)
	if err != nil {
		return err
	}
	c.Close()
	fmt.Println("connected")
	return nil
}

// ---- syscall reachability ----------------------------------------------------

// cmdTrySyscalls makes harmless calls to syscalls a hardening filter would
// block, and prints the errno each one returned. EPERM where the unfiltered
// baseline returns something else means the filter blocked it.
func cmdTrySyscalls() {
	name := func(e syscall.Errno) string {
		if e == 0 {
			return "ok"
		}
		return unix.ErrnoName(e)
	}
	// PEEKDATA on a process we are not tracing: ESRCH normally, EPERM if filtered.
	_, _, e := unix.RawSyscall6(unix.SYS_PTRACE, unix.PTRACE_PEEKDATA, 1, 0, 0, 0, 0)
	fmt.Printf("ptrace=%s\n", name(e))

	session := int(unix.KEY_SPEC_SESSION_KEYRING)
	_, _, e = unix.RawSyscall6(unix.SYS_KEYCTL, unix.KEYCTL_GET_KEYRING_ID, uintptr(session), 0, 0, 0, 0)
	fmt.Printf("keyctl=%s\n", name(e))

	var params [120]byte // struct io_uring_params, zeroed
	r, _, e := unix.Syscall(unix.SYS_IO_URING_SETUP, 1, uintptr(unsafe.Pointer(&params[0])), 0)
	if e == 0 {
		unix.Close(int(r))
	}
	fmt.Printf("io_uring=%s\n", name(e))
}

// ---- timing --------------------------------------------------------------------

type timing struct {
	N          int     `json:"n"`
	Fails      int     `json:"fails"`
	P50ms      float64 `json:"p50_ms"`
	P95ms      float64 `json:"p95_ms"`
	MaxMs      float64 `json:"max_ms"`
	FirstError string  `json:"first_error,omitempty"`
}

func timeLoop(n int, argv []string) timing {
	t := timing{N: n}
	var ds []float64
	for i := 0; i < n; i++ {
		c := exec.Command(argv[0], argv[1:]...)
		var stderr bytes.Buffer
		c.Stderr = &stderr
		start := time.Now()
		err := c.Run()
		d := time.Since(start)
		if err != nil {
			t.Fails++
			if t.FirstError == "" {
				t.FirstError = strings.TrimSpace(err.Error() + ": " + stderr.String())
			}
			continue
		}
		ds = append(ds, float64(d.Microseconds())/1000)
	}
	if len(ds) > 0 {
		sort.Float64s(ds)
		t.P50ms, t.P95ms, t.MaxMs = percentile(ds, 50), percentile(ds, 95), ds[len(ds)-1]
	}
	return t
}

func percentile(sorted []float64, p float64) float64 {
	i := int(math.Ceil(p/100*float64(len(sorted)))) - 1
	if i < 0 {
		i = 0
	}
	return sorted[i]
}

func cmdTimeLoop(args []string) error {
	fs := flag.NewFlagSet("time-loop", flag.ContinueOnError)
	n := fs.Int("n", 100, "iterations")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("missing command after --")
	}
	return json.NewEncoder(os.Stdout).Encode(timeLoop(*n, fs.Args()))
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
