package cli

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func run(args ...string) (code int, stdout, stderr string) {
	var out, errb bytes.Buffer
	code = Run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestRunExitCodes(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string // substring; "" means stdout must be empty
		wantStderr string // substring; "" means stderr must be empty
	}{
		{"no arguments shows usage on stderr", nil, ExitEnvUsage, "", "Usage:"},
		{"help", []string{"help"}, ExitOK, "Usage:", ""},
		{"-h", []string{"-h"}, ExitOK, "Usage:", ""},
		{"--help", []string{"--help"}, ExitOK, "Usage:", ""},
		{"unknown command", []string{"frobnicate"}, ExitEnvUsage, "", `unknown command "frobnicate"`},
		{"version", []string{"version"}, ExitOK, "guardpm ", ""},
		{"version rejects arguments", []string{"version", "--json"}, ExitEnvUsage, "", "takes no arguments"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := run(tt.args...)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", code, tt.wantCode)
			}
			checkStream(t, "stdout", stdout, tt.wantStdout)
			checkStream(t, "stderr", stderr, tt.wantStderr)
		})
	}
}

func checkStream(t *testing.T, name, got, want string) {
	t.Helper()
	if want == "" {
		if got != "" {
			t.Errorf("%s = %q, want empty", name, got)
		}
		return
	}
	if !strings.Contains(got, want) {
		t.Errorf("%s = %q, want it to contain %q", name, got, want)
	}
}

func TestUsageListsEveryCommand(t *testing.T) {
	_, stdout, _ := run("help")
	for _, c := range commands {
		if !strings.Contains(stdout, c.name) || !strings.Contains(stdout, c.summary) {
			t.Errorf("help does not list %q with its summary:\n%s", c.name, stdout)
		}
	}
}

func TestPanicIsInternalError(t *testing.T) {
	saved := commands
	t.Cleanup(func() { commands = saved })
	commands = append(append([]command{}, saved...), command{
		name: "boom",
		run:  func([]string, io.Writer, io.Writer) int { panic("kaboom") },
	})

	code, _, stderr := run("boom")
	if code != ExitInternal {
		t.Errorf("exit code = %d, want %d (internal error)", code, ExitInternal)
	}
	if !strings.Contains(stderr, "internal error: kaboom") {
		t.Errorf("stderr = %q, want the panic value", stderr)
	}
}

func TestBuildFactsString(t *testing.T) {
	tests := []struct {
		name string
		f    buildFacts
		want string
	}{
		{
			"no vcs info",
			buildFacts{Version: "dev", GoVersion: "go1.27.4", Platform: "linux/amd64"},
			"guardpm dev go1.27.4 linux/amd64",
		},
		{
			"clean checkout, revision shortened to 12",
			buildFacts{Version: "dev", Revision: "6be336c1a2b3c4d5e6f7", GoVersion: "go1.27.4", Platform: "linux/amd64"},
			"guardpm dev (commit 6be336c1a2b3) go1.27.4 linux/amd64",
		},
		{
			"modified checkout",
			buildFacts{Version: "v0.1.0", Revision: "abc", Modified: true, GoVersion: "go1.27.4", Platform: "linux/arm64"},
			"guardpm v0.1.0 (commit abc, modified) go1.27.4 linux/arm64",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.f.String(); got != tt.want {
				t.Errorf("String() = %q, want %q", got, tt.want)
			}
		})
	}
}
