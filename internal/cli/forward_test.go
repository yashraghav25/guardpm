package cli

import (
	"bufio"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// __forward's arguments, and its exit code: the command's own. (The relay
// itself is tested end to end, through real sandboxes and the proxy.)
func TestForwardUsage(t *testing.T) {
	for _, args := range [][]string{
		{"--", "true"},
		{"--socket", "/s"},
		{"--socket", "/s", "--listen"},
		{"--socket", "/s", "--listen", "127.0.0.1:0"},
		{"--socket", "/s", "--listen", "0.0.0.0:3128", "--", "true"}, // never off loopback
		{"--socket", "/s", "--listen", "10.0.0.1:3128", "--", "true"},
		{"--socket", "/s", "--listen", "127.0.0.1:0", "--bogus", "x", "--", "true"},
	} {
		if code, _, stderr := run(append([]string{"__forward"}, args...)...); code != ExitEnvUsage || !strings.Contains(stderr, "guardpm __forward") {
			t.Errorf("%q: exit %d, stderr %q", args, code, stderr)
		}
	}
}

func TestForwardPassesTheExitCode(t *testing.T) {
	for script, want := range map[string]int{"exit 0": 0, "exit 3": 3, "kill -TERM $$": 128 + 15} {
		code, _, stderr := run("__forward", "--socket", "/nonexistent.sock", "--listen", "127.0.0.1:0", "--", "/bin/sh", "-c", script)
		if code != want {
			t.Errorf("%q: exit %d, want %d (%s)", script, code, want, stderr)
		}
	}
}

// While the command runs, connections to the loopback port reach the
// socket, both ways.
func TestForwardRelays(t *testing.T) {
	dir, err := os.MkdirTemp("", "gf")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "p.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }() // echo
		}
	}()
	// A free loopback port for __forward to listen on.
	probe, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := probe.Addr().String()
	probe.Close()

	done := make(chan int, 1)
	go func() {
		code, _, _ := run("__forward", "--socket", sock, "--listen", addr, "--", "/bin/sh", "-c", "sleep 2")
		done <- code
	}()
	var c net.Conn
	for i := 0; i < 50; i++ {
		if c, err = net.Dial("tcp", addr); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("__forward never listened: %v", err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "hello\n")
	if line, err := bufio.NewReader(c).ReadString('\n'); err != nil || line != "hello\n" {
		t.Errorf("relayed %q, %v", line, err)
	}
	if code := <-done; code != 0 {
		t.Errorf("exit %d", code)
	}
}
