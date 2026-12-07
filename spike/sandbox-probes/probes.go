package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// Result is one answered question. Status is PASS/FAIL against the spec's
// expectation, or INFO when the probe answers an open question.
type Result struct {
	ID       string   `json:"id"`
	Question string   `json:"question"`
	Status   string   `json:"status"`
	Observed string   `json:"observed"`
	Details  []string `json:"details,omitempty"`
}

func (h *harness) allProbes() []Result {
	// P0: every other probe needs the outer sandbox. If it can't start, say
	// so once, clearly, instead of reporting a wall of derived failures.
	p0 := Result{ID: "P0", Question: "Can the OUTER sandbox start at all (one level of bwrap with the planned flags)?"}
	pre := h.run(opts{outerOnly: true, cmd: []string{"/usr/bin/true"}})
	if pre.Code != 0 {
		p0.Status = "FAIL"
		p0.Observed = "no: " + firstLine(pre.Stderr) + " (no other probe can run, so none were attempted)"
		p0.Details = []string{describe(pre)}
		return []Result{p0}
	}
	p0.Status, p0.Observed = "PASS", "yes"

	rs := []Result{p0}
	rs = append(rs, h.probeNested())
	rs = append(rs, h.probeInnerUserNS()...)
	rs = append(rs, h.probeLandlockABI())
	rs = append(rs, h.probeLandlockExec()...)
	rs = append(rs, h.probeSeccomp()...)
	rs = append(rs, h.probeSocket()...)
	rs = append(rs, h.probeInotify()...)
	rs = append(rs, h.probeTeardown()...)
	rs = append(rs, h.probeTiming()...)
	return rs
}

// check compares printed key=value pairs with what the spec expects.
func check(kv, want map[string]string) (status, observed string) {
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	status = "PASS"
	var parts []string
	for _, k := range keys {
		got := kv[k]
		if got == "" {
			got = "(missing)"
		}
		mark := ""
		if got != want[k] {
			status, mark = "FAIL", fmt.Sprintf(" (expected %s)", want[k])
		}
		parts = append(parts, k+"="+got+mark)
	}
	return status, strings.Join(parts, ", ")
}

// innerFailed reports whether a bwrap layer itself refused to start before
// the probe's command ran (bwrap prefixes its own errors with "bwrap:").
// INFO probes must not draw conclusions from such runs.
func innerFailed(out runOut) bool {
	return out.Code != 0 && strings.Contains(out.Stderr, "bwrap:")
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return line
}

func describe(out runOut) string {
	s := fmt.Sprintf("exit %d in %s", out.Code, out.Dur.Round(time.Millisecond))
	if e := strings.TrimSpace(out.Stderr); e != "" {
		s += "; stderr: " + truncate(e, 500)
	}
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// ---- P1: nesting ---------------------------------------------------------------

func (h *harness) probeNested() Result {
	r := Result{ID: "P1", Question: "Does bwrap start nested inside bwrap with the planned flags on both layers, and is the inner sandbox isolated (no /mnt, no real home, no outer run folder, no network, clean env)?"}
	script := fmt.Sprintf(`echo inner=ok
if [ -e /mnt ]; then echo mnt=visible; else echo mnt=absent; fi
if [ -e %q ]; then echo hosthome=visible; else echo hosthome=absent; fi
if [ -e %s ]; then echo outer_run=visible; else echo outer_run=absent; fi
echo env_names=$(env | cut -d= -f1 | sort | tr '\n' ' ')
if %s tcp-dial 1.1.1.1:53 >/dev/null 2>&1; then echo net=reachable; else echo net=blocked; fi`,
		h.hostHome, inRun, inBin)
	out := h.run(opts{cmd: []string{"/bin/sh", "-c", script}})
	kv := out.kv()
	r.Status, r.Observed = check(kv, map[string]string{
		"inner": "ok", "mnt": "absent", "hosthome": "absent", "outer_run": "absent", "net": "blocked",
	})
	r.Observed += "; env vars: " + strings.TrimSpace(kv["env_names"])
	r.Details = []string{describe(out)}
	return r
}

// userNSScript reports whether a process can still create user namespaces,
// i.e. whether it could build yet another sandbox layer of its own.
const userNSScript = `if unshare -U true 2>/dev/null; then echo userns=allowed; else echo userns=blocked; fi
if bwrap --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 -- /usr/bin/true 2>/dev/null; then echo bwrap=allowed; else echo bwrap=blocked; fi`

func (h *harness) probeInnerUserNS() []Result {
	a := Result{ID: "P1b", Status: "INFO", Question: "Inner sandbox WITHOUT --disable-userns: can a script create its own user namespace / sandbox?"}
	out := h.run(opts{cmd: []string{"/bin/sh", "-c", userNSScript}})
	kv := out.kv()
	a.Observed = fmt.Sprintf("userns=%s, bwrap=%s", kv["userns"], kv["bwrap"])
	if innerFailed(out) {
		a.Status, a.Observed = "FAIL", "inner sandbox did not start: "+firstLine(out.Stderr)
	}
	a.Details = []string{describe(out)}

	b := Result{ID: "P1c", Question: "Inner sandbox WITH --unshare-user --disable-userns (outer unchanged): does it still start, and are further namespaces blocked for the script?"}
	out = h.run(opts{innerExtra: []string{"--unshare-user", "--disable-userns"}, cmd: []string{"/bin/sh", "-c", "echo inner=ok\n" + userNSScript}})
	b.Status, b.Observed = check(out.kv(), map[string]string{"inner": "ok", "userns": "blocked", "bwrap": "blocked"})
	b.Details = []string{describe(out)}
	return []Result{a, b}
}

// ---- P2/P3: Landlock -------------------------------------------------------------

func (h *harness) probeLandlockABI() Result {
	r := Result{ID: "P2", Question: "Landlock ABI on the host, and inside a nested sandbox?"}
	host, err := landlockABI()
	out := h.run(opts{cmd: []string{inBin, "landlock-abi"}})
	nested := out.kv()["abi"]
	r.Observed = fmt.Sprintf("host ABI %d, nested ABI %s", host, nested)
	if err != nil {
		r.Observed = "host: " + err.Error() + "; nested: " + nested
	}
	r.Status = "FAIL"
	if err == nil && host >= 1 && nested == fmt.Sprint(host) {
		r.Status = "PASS"
	}
	r.Details = []string{describe(out)}
	return r
}

type llCase struct {
	id, question  string
	execs, writes []string
	setup         string   // runs unrestricted inside the inner sandbox first
	script        string   // runs under Landlock via /bin/sh -c
	direct        []string // or: exec this argv directly under Landlock
	want          map[string]string
	info          bool // answers an open question rather than checking an expectation
	needsNode     bool
}

func (h *harness) probeLandlockExec() []Result {
	sh, ld, node := h.shReal, h.loaderReal, h.nodeReal
	cases := []llCase{
		{
			id: "P3a", needsNode: true,
			question: "Landlock EXECUTE inside a nested sandbox: with only sh, node and the ELF loader allowed, do node and sh work while /usr/bin/cat and a freshly dropped binary are denied?",
			execs:    []string{sh, ld, node},
			setup:    "cp /usr/bin/true /tmp/dropped",
			script: `if node -e 'process.exit(0)'; then echo node=ok; else echo node=denied; fi
if /usr/bin/cat /dev/null 2>/dev/null; then echo cat=ok; else echo cat=denied; fi
if /tmp/dropped 2>/dev/null; then echo dropped=ok; else echo dropped=denied; fi`,
			want: map[string]string{"node": "ok", "cat": "denied", "dropped": "denied"},
		},
		{
			id: "P3b", needsNode: true, info: true,
			question: "Is the ELF loader (ld-linux) itself subject to Landlock EXECUTE? node allowed, loader NOT allowed.",
			execs:    []string{node},
			direct:   []string{node, "-e", "console.log('node=ok')"},
		},
		{
			id: "P3c", needsNode: true,
			question: "Same as P3b but with the loader allowed: does node run?",
			execs:    []string{node, ld},
			direct:   []string{node, "-e", "console.log('node=ok')"},
			want:     map[string]string{"node": "ok"},
		},
		{
			id:       "P3d",
			question: "Landlock write rules: writes allowed beneath /tmp and /dev/null only. Is /tmp writable, the fake home not, /dev/null still usable?",
			execs:    []string{sh, ld},
			writes:   []string{"/tmp", "/dev/null"},
			script: `if echo x > /tmp/ok.txt; then echo tmp=ok; else echo tmp=denied; fi
if (echo x > /home/sandbox/evil) 2>/dev/null; then echo home=ok; else echo home=denied; fi
if echo x > /dev/null; then echo devnull=ok; else echo devnull=denied; fi`,
			want: map[string]string{"tmp": "ok", "home": "denied", "devnull": "ok"},
		},
		{
			id: "P3e", info: true,
			question: "If write rules are on but /dev/null is NOT explicitly allowed, can scripts still redirect to /dev/null?",
			execs:    []string{sh, ld},
			writes:   []string{"/tmp"},
			script:   `if (echo x > /dev/null); then echo devnull=ok; else echo devnull=denied; fi`,
		},
		{
			id:       "P3f",
			question: "A shell script inside the package folder (/tmp/pkg/hello.sh): denied when run directly (no EXECUTE on the folder), but allowed as `sh hello.sh`?",
			execs:    []string{sh, ld},
			setup:    `mkdir -p /tmp/pkg && printf '#!/bin/sh\necho hi\n' > /tmp/pkg/hello.sh && chmod 755 /tmp/pkg/hello.sh`,
			script: `if /tmp/pkg/hello.sh >/dev/null 2>&1; then echo direct=ok; else echo direct=denied; fi
if sh /tmp/pkg/hello.sh >/dev/null 2>&1; then echo via_sh=ok; else echo via_sh=denied; fi`,
			want: map[string]string{"direct": "denied", "via_sh": "ok"},
		},
		{
			id:       "P3g",
			question: "Same script with EXECUTE granted beneath the package folder: does it run directly?",
			execs:    []string{sh, ld, "/tmp/pkg"},
			setup:    `mkdir -p /tmp/pkg && printf '#!/bin/sh\necho hi\n' > /tmp/pkg/hello.sh && chmod 755 /tmp/pkg/hello.sh`,
			script:   `if /tmp/pkg/hello.sh >/dev/null 2>&1; then echo direct=ok; else echo direct=denied; fi`,
			want:     map[string]string{"direct": "ok"},
		},
	}

	var rs []Result
	for _, c := range cases {
		r := Result{ID: c.id, Question: c.question}
		if c.needsNode && node == "" {
			r.Status, r.Observed = "INFO", "skipped: node not installed"
			rs = append(rs, r)
			continue
		}
		target := c.direct
		if target == nil {
			target = []string{"/bin/sh", "-c", c.script}
		}
		setup := c.setup
		if setup == "" {
			setup = "true"
		}
		cmd := append([]string{"/bin/sh", "-c", setup + "\nexec \"$@\"", "sh",
			inBin, "landlock-exec", "--exec", strings.Join(c.execs, ","), "--write", strings.Join(c.writes, ","), "--"},
			target...)
		out := h.run(opts{cmd: cmd})
		kv := out.kv()
		if c.info && innerFailed(out) {
			r.Status, r.Observed = "FAIL", "inner sandbox did not start: "+firstLine(out.Stderr)
		} else if c.info {
			r.Status = "INFO"
			switch c.id {
			case "P3b":
				if kv["node"] == "ok" {
					r.Observed = "node ran: the ELF loader is NOT checked separately by Landlock EXECUTE"
				} else {
					r.Observed = "node failed to start: the ELF loader IS subject to Landlock EXECUTE and must be allowed"
				}
			case "P3e":
				r.Observed = "devnull=" + kv["devnull"]
				if kv["devnull"] != "ok" {
					r.Observed += ": /dev/null must be in the write allowlist when write rules are on"
				}
			}
		} else {
			r.Status, r.Observed = check(kv, c.want)
		}
		r.Details = []string{fmt.Sprintf("exec allow: %v; write allow: %v", c.execs, c.writes), describe(out)}
		rs = append(rs, r)
	}
	return rs
}

// ---- P4: seccomp on the outer sandbox ---------------------------------------------

func (h *harness) probeSeccomp() []Result {
	cmd := []string{inBin, "try-syscalls"}
	baseline := h.run(opts{cmd: cmd})
	bkv := baseline.kv()
	syscalls := func(kv map[string]string) string {
		return fmt.Sprintf("ptrace=%s keyctl=%s io_uring=%s", kv["ptrace"], kv["keyctl"], kv["io_uring"])
	}
	baselineStarted := baseline.Code == 0 && bkv["ptrace"] != ""
	rs := []Result{{
		ID: "P4-baseline", Status: "INFO",
		Question: "Without any seccomp filter, what do ptrace/keyctl/io_uring return inside the nested sandbox? (reference for P4a–c)",
		Observed: syscalls(bkv), Details: []string{describe(baseline)},
	}}
	if !baselineStarted {
		rs[0].Status, rs[0].Observed = "FAIL", "inner sandbox did not start without any filter: "+firstLine(baseline.Stderr)
	}
	for i, f := range filters {
		r := Result{
			ID:       fmt.Sprintf("P4%c", 'a'+i),
			Question: fmt.Sprintf("seccomp filter %q (%s) on the OUTER sandbox: can the inner bwrap still start?", f.name, f.purpose),
		}
		out := h.run(opts{seccomp: buildFilter(f), cmd: cmd})
		kv := out.kv()
		started := out.Code == 0 && kv["ptrace"] != ""
		blocked := func(k string) bool { return kv[k] == "EPERM" && bkv[k] != "EPERM" }
		switch f.name {
		case "block-userns":
			switch {
			case !baselineStarted:
				r.Status, r.Observed = "FAIL", "inconclusive: the inner sandbox doesn't start even without a filter"
			case started:
				r.Status, r.Observed = "FAIL", "inner started even though user namespaces were blocked: "+syscalls(kv)
			default:
				r.Status, r.Observed = "PASS", "inner failed to start, as expected for this control: "+firstLine(out.Stderr)
			}
		default:
			if !started {
				r.Status, r.Observed = "FAIL", "inner sandbox did not start: "+firstLine(out.Stderr)
			} else {
				r.Status, r.Observed = "PASS", "inner started; "+syscalls(kv)
				if kv["ptrace"] != "EPERM" {
					r.Status = "FAIL"
					r.Observed += " (ptrace not blocked)"
				}
				if f.name == "hardening" {
					r.Observed += fmt.Sprintf(" — newly blocked vs baseline: keyctl=%v io_uring=%v", blocked("keyctl"), blocked("io_uring"))
				}
			}
		}
		r.Details = []string{describe(out)}
		rs = append(rs, r)
	}
	return rs
}

// ---- P5: proxy socket through both layers -----------------------------------------

func (h *harness) probeSocket() []Result {
	sockPath := filepath.Join(h.runDir, "sock", "pkgA.sock")
	os.MkdirAll(filepath.Dir(sockPath), 0o755)
	os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return []Result{{ID: "P5", Status: "FAIL", Question: "socket setup", Observed: err.Error()}}
	}
	var hits atomic.Int64
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprintf(w, "hello-from-host-via-pkgA.sock%s", r.URL.Path)
	})}
	go srv.Serve(ln)
	defer srv.Close()

	script := fmt.Sprintf(`%[1]s forward --listen 127.0.0.1:18080 --sock %[2]s &
i=0
while [ $i -lt 50 ]; do
  if out=$(%[1]s http-get http://127.0.0.1:18080/hello 2>/dev/null); then echo "body=$out"; break; fi
  i=$((i+1)); sleep 0.1
done
if [ -e %[3]s ]; then echo outer_run=visible; else echo outer_run=absent; fi`, inBin, inSock, inRun)

	var rs []Result
	for i, mode := range []string{"--ro-bind", "--bind"} {
		r := Result{
			ID:       fmt.Sprintf("P5%c", 'a'+i),
			Question: fmt.Sprintf("Host Unix socket → outer run folder → inner (%s of the single socket file) → loopback forwarder: does an HTTP request from the inner sandbox reach the host?", mode),
		}
		before := hits.Load()
		out := h.run(opts{innerExtra: []string{mode, inRun + "/sock/pkgA.sock", inSock}, cmd: []string{"/bin/sh", "-c", script}})
		r.Status, r.Observed = check(out.kv(), map[string]string{
			"body": "hello-from-host-via-pkgA.sock/hello", "outer_run": "absent",
		})
		r.Observed += fmt.Sprintf("; host server saw %d request(s)", hits.Load()-before)
		r.Details = []string{describe(out)}
		rs = append(rs, r)
	}
	return rs
}

// ---- P6: inotify on bind-mounted decoys ---------------------------------------------

func (h *harness) probeInotify() []Result {
	home := filepath.Join(h.runDir, "home", "pkgA")
	awsDir := filepath.Join(home, ".aws")
	cred := filepath.Join(awsDir, "credentials")
	os.MkdirAll(awsDir, 0o755)
	os.WriteFile(cred, []byte("[default]\naws_access_key_id = AKIADECOYDECOYDECOY0\naws_secret_access_key = decoy/decoy/decoy/decoy/decoy/decoy00000\n"), 0o600)

	w, err := newWatcher()
	if err != nil {
		return []Result{{ID: "P6", Status: "FAIL", Question: "inotify setup", Observed: err.Error()}}
	}
	defer w.close()
	if err := w.add(cred, unix.IN_OPEN|unix.IN_ACCESS|unix.IN_CLOSE_NOWRITE|unix.IN_ATTRIB); err != nil {
		return []Result{{ID: "P6", Status: "FAIL", Question: "inotify setup", Observed: err.Error()}}
	}
	if err := w.add(awsDir, unix.IN_OPEN|unix.IN_ISDIR); err != nil {
		return []Result{{ID: "P6", Status: "FAIL", Question: "inotify setup", Observed: err.Error()}}
	}

	cases := []struct {
		id, what, script string
		wantFileOpen     bool
		needsNode        bool
	}{
		{"P6a", "stat only (`[ -e ]`)", `[ -e "$HOME/.aws/credentials" ] && echo exists=1`, false, false},
		{"P6b", "list the directory (`ls ~/.aws`)", `ls "$HOME/.aws" >/dev/null`, false, false},
		{"P6c", "read with `cat`", `cat "$HOME/.aws/credentials" >/dev/null`, true, false},
		{"P6d", "read with node `fs.readFileSync`", `node -e "require('fs').readFileSync(process.env.HOME+'/.aws/credentials')"`, true, true},
	}
	var rs []Result
	for _, c := range cases {
		r := Result{ID: c.id, Question: "Decoy ~/.aws/credentials bind-mounted into the inner sandbox; script does: " + c.what + ". Does the HOST-side inotify watcher see it?"}
		if c.needsNode && h.nodeReal == "" {
			r.Status, r.Observed = "INFO", "skipped: node not installed"
			rs = append(rs, r)
			continue
		}
		w.drain()
		out := h.run(opts{innerExtra: []string{"--bind", inRun + "/home/pkgA", inHome}, cmd: []string{"/bin/sh", "-c", c.script}})
		time.Sleep(200 * time.Millisecond)
		evs := w.drain()
		fileOpened := false
		for _, e := range evs {
			if strings.HasPrefix(e, "credentials:") && strings.Contains(e, "OPEN") {
				fileOpened = true
			}
		}
		r.Observed = fmt.Sprintf("credentials opened=%v; events: %s", fileOpened, strings.Join(evs, ", "))
		if len(evs) == 0 {
			r.Observed = "credentials opened=false; no events"
		}
		r.Status = "PASS"
		if fileOpened != c.wantFileOpen || out.Code != 0 {
			r.Status = "FAIL"
		}
		r.Details = []string{describe(out)}
		rs = append(rs, r)
	}
	return rs
}

// ---- P7: teardown ----------------------------------------------------------------------

func pgrep(pattern string) []string {
	out, _ := exec.Command("pgrep", "-f", pattern).Output()
	return strings.Fields(string(out))
}

func (h *harness) probeTeardown() []Result {
	defer exec.Command("pkill", "-f", `^sleep 30[12]\.`).Run()

	a := Result{ID: "P7a", Question: "A script starts a detached background process (setsid … &) and exits normally. Is that process gone once the sandboxes exit?"}
	out := h.run(opts{cmd: []string{"/bin/sh", "-c", `setsid sleep 301.5 >/dev/null 2>&1 & echo started=1`}})
	time.Sleep(300 * time.Millisecond)
	left := pgrep(`^sleep 301\.5`)
	switch {
	case out.Code != 0 || out.kv()["started"] != "1":
		a.Status, a.Observed = "FAIL", "inconclusive: the script never ran: "+firstLine(out.Stderr)
	case len(left) > 0:
		a.Status, a.Observed = "FAIL", fmt.Sprintf("still running on host: pids %v", left)
	default:
		a.Status, a.Observed = "PASS", "no process left behind"
	}
	a.Details = []string{describe(out)}

	b := Result{ID: "P7b", Question: "Scripts still running (one detached with setsid) when guardpm kills the OUTER bwrap from the host. Is everything inside both layers gone?"}
	c, err := h.outerCmd(context.Background(), opts{cmd: []string{"/bin/sh", "-c", `setsid sleep 302.5 >/dev/null 2>&1 & sleep 302.6`}})
	if err == nil {
		err = c.Start()
	}
	if err != nil {
		b.Status, b.Observed = "FAIL", err.Error()
		return []Result{a, b}
	}
	time.Sleep(1500 * time.Millisecond)
	before := pgrep(`^sleep 302\.`)
	c.Process.Kill()
	c.Wait()
	time.Sleep(500 * time.Millisecond)
	after := pgrep(`^sleep 302\.`)
	b.Observed = fmt.Sprintf("%d sandboxed sleep process(es) before kill, %d after", len(before), len(after))
	b.Status = "PASS"
	if len(before) != 2 || len(after) != 0 {
		b.Status = "FAIL"
	}
	return []Result{a, b}
}

// ---- P8: start-up cost ----------------------------------------------------------------

func (h *harness) probeTiming() []Result {
	const n = 100
	single := append(append([]string{"bwrap"}, h.base()...), "--dir", inHome, "--", "/usr/bin/true")
	full := append([]string{"bwrap"}, h.outerArgs(opts{cmd: []string{"/usr/bin/true"}})...)

	inLoop := func(argv []string) timing {
		out := h.run(opts{outerOnly: true, timeout: 5 * time.Minute,
			cmd: append([]string{inBin, "time-loop", "--n", fmt.Sprint(n), "--"}, argv...)})
		var t timing
		if err := json.Unmarshal([]byte(out.Stdout), &t); err != nil {
			t.FirstError = "could not run time-loop in outer sandbox: " + describe(out)
		}
		return t
	}
	inner := inLoop(h.innerArgv(nil, "/usr/bin/true"))
	innerLL := inLoop(h.innerArgv(nil, inBin, "landlock-exec", "--exec", "/usr/bin/true,"+h.loaderReal, "--", "/usr/bin/true"))

	mk := func(id, q string, t timing, targetP50, targetP95 float64) Result {
		r := Result{ID: id, Question: q, Status: "INFO"}
		r.Observed = fmt.Sprintf("p50 %.1f ms, p95 %.1f ms, max %.1f ms over %d runs (%d failed)", t.P50ms, t.P95ms, t.MaxMs, t.N, t.Fails)
		if t.FirstError != "" {
			r.Details = []string{"first error: " + truncate(t.FirstError, 500)}
		}
		if t.N-t.Fails <= 0 {
			r.Status = "FAIL"
			r.Observed = "no successful runs"
			return r
		}
		if targetP50 > 0 {
			r.Status = "PASS"
			if t.Fails > 0 || t.P50ms > targetP50 || t.P95ms > targetP95 {
				r.Status = "FAIL"
			}
			r.Observed += fmt.Sprintf(" — benchmark target p50 < %.0f ms, p95 < %.0f ms", targetP50, targetP95)
		}
		return r
	}
	return []Result{
		mk("P8a", "Start-up cost of ONE bwrap sandbox running /usr/bin/true (host baseline)", timeLoop(n, single), 0, 0),
		mk("P8b", "Fresh outer + inner sandbox per run (worst case; guardpm starts the outer once per install)", timeLoop(n, full), 0, 0),
		mk("P8c", "Inner sandbox started from inside an existing outer sandbox (the real per-script cost)", inner, 0, 0),
		mk("P8d", "Inner sandbox + Landlock exec wrapper, from inside the outer (per-script cost incl. __exec)", innerLL, 50, 150),
	}
}
