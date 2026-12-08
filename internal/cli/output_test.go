package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/yashraghav25/guardpm/internal/allow"
	"github.com/yashraghav25/guardpm/internal/runplan"
)

// M25: the shim keeps the end of a script's output, bounded, newest kept.
func TestOutputLogKeepsTheEnd(t *testing.T) {
	path := t.TempDir() + "/a.log"
	o := openOutputLog(path)
	if o == nil {
		t.Fatal("not opened")
	}
	line := strings.Repeat("y", 99) + "\n"
	for i := range 5000 { // ~500 KiB: several segments
		if i == 4999 {
			line = "the very last line\n"
		}
		if n, err := o.Write([]byte(line)); n != len(line) || err != nil {
			t.Fatalf("write: %d, %v", n, err)
		}
	}
	o.Close()
	for _, p := range []string{path, path + ".1"} {
		fi, err := os.Stat(p)
		if err != nil || fi.Size() > runplan.OutputSegment {
			t.Errorf("%s: %v, %d bytes (segment %d)", p, err, fi.Size(), runplan.OutputSegment)
		}
	}
	tail := runplan.OutputTail(path, 30)
	if len(tail) != 30 || tail[29] != "the very last line" {
		t.Errorf("tail: %d lines, last %q", len(tail), tail[len(tail)-1])
	}
	// One huge write keeps only its end.
	o = openOutputLog(path)
	o.Write([]byte(strings.Repeat("z", 3*runplan.OutputSegment) + "\nend\n"))
	o.Close()
	if fi, _ := os.Stat(path); fi.Size() > runplan.OutputSegment {
		t.Errorf("a single write grew the file to %d bytes", fi.Size())
	}
	if tail := runplan.OutputTail(path, 1); len(tail) != 1 || tail[0] != "end" {
		t.Errorf("tail %q", tail)
	}
}

func TestOutputLogNeverFailsTheScript(t *testing.T) {
	if openOutputLog("") != nil || openOutputLog("/nonexistent/dir/x.log") != nil {
		t.Error("an output log where there can be none")
	}
}

func TestGrantFlag(t *testing.T) {
	for k, want := range map[allow.Kind]string{
		allow.OwnFile: "--exec-own", allow.BuildTool: "--build-tools", allow.Program: "--allow-program make",
		allow.Forbidden: "", allow.Other: "",
	} {
		if got := grantFlag(k, "make"); got != want {
			t.Errorf("grantFlag(%v) = %q, want %q", k, got, want)
		}
	}
}

// --json and --script-timeout are checked before anything runs.
func TestCIFlagsRefused(t *testing.T) {
	dir := t.TempDir()
	saved := getwd
	t.Cleanup(func() { getwd = saved })
	getwd = func() (string, error) { return dir, nil }
	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{"--script-timeout", "0s"}, "--script-timeout \"0s\": give a duration from 1s to 2h0m0s"},
		{[]string{"--script-timeout=3h"}, "--script-timeout \"3h\""},
		{[]string{"--script-timeout", "soon"}, "--script-timeout \"soon\""},
		{[]string{"--script-timeout"}, "--script-timeout needs a value"},
		{[]string{"--json"}, "--json needs a value"},
		{[]string{"--json="}, "--json needs a file name"},
		{[]string{"--json", "no/such/folder/r.json"}, "its folder doesn't exist"},
		{[]string{"--json", "."}, "is a folder"},
		{[]string{"--plan", "--json", "r.json"}, "--json is for a run"},
		{[]string{"--fast"}, "unknown argument \"--fast\""},
	} {
		var out, errb strings.Builder
		if code := runCI(tt.args, &out, &errb); code != ExitEnvUsage || !strings.Contains(errb.String(), tt.want) {
			t.Errorf("%v: exit %d, stderr %q, want %q", tt.args, code, errb.String(), tt.want)
		}
	}
}
