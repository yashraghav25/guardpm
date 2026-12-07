# M2 spike — sandbox primitives

Throwaway evidence-gathering code for milestone M2. Product code never imports
anything from `spike/`. Findings are written up in
[`docs/spike-results.md`](../../docs/spike-results.md#m2--sandbox-primitives).

`sbxprobe` is one static Go binary with two roles:

- **On the host**, `run-all` builds outer and inner bubblewrap sandboxes using
  the mount layout from spec D6/D7, runs every probe, and writes
  `results/results.json` and `results/summary.md`.
- **Inside the sandboxes**, it's bind-mounted read-only at `/opt/guardpm/sbxprobe`
  and provides the helpers the real guardpm binary will provide:
  - `landlock-exec`, a stand-in for `__exec`
  - `forward`, a stand-in for `__forward`
  - `try-syscalls`, `time-loop`, `http-get` and `tcp-dial`

| Probes | Question |
|---|---|
| P1, P1b, P1c | Nesting with the planned flags, the inner sandbox's isolation, and `--disable-userns` on the inner sandbox |
| P2, P3a–g | Landlock ABI; exec and write rules inside a nested sandbox; the ELF loader; `/dev/null`; scripts in the package folder |
| P4 | seccomp filters on the **outer** sandbox versus the inner bwrap starting |
| P5a–b | Host Unix socket → both layers → loopback forwarder → HTTP |
| P6a–d | Host-side inotify on a bind-mounted decoy file (`stat`, `ls`, `cat`, node) |
| P7a–b | Detached processes after a normal exit, and after the outer sandbox is killed |
| P8a–d | Start-up cost (100 runs each) |

## Run

```bash
spike/sandbox-probes/run.sh                         # about 6 s; needs go, bwrap, pgrep
RESULTS_DIR=/tmp/ci-results spike/sandbox-probes/run.sh
```

The exit code is 0 when every probe passes and 1 when any fails, so CI (M3)
can gate on it. Scratch files go to `.work/` (git-ignored), and machine-specific
paths in the results are replaced with `<work>`, `<spike>` and `<home>`.
