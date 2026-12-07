# guardpm — Spike Results

Evidence for the assumptions in [spec.md](spec.md), gathered by milestones M1–M3
([milestones.md](milestones.md)). Each section links to the raw output it is based on.

| Milestone | Status |
|---|---|
| M1 — npm behaviour probes | ✅ Done (WSL), 2026-12-07 |
| M2 — sandbox primitives on WSL | ✅ Done (WSL), 2026-12-07 |
| M3 — CI run and go/no-go | ✅ **GO nested**, 2026-12-07 (two CI runs). Conditions decided (U1/U2 → spec D18). **The spike phase is complete.** |

---

## M1 — npm behaviour probes

**Environment:** Ubuntu 24.04.5 on WSL2 (kernel 6.18.58.1), Node 26.14.0, **npm 11.21.3**, bubblewrap 0.9.0.
**Harness:** [`spike/npm-probes/`](../spike/npm-probes/README.md). Run it with `spike/npm-probes/run.sh`.
**Raw evidence:** [`spike/npm-probes/results/summary.md`](../spike/npm-probes/results/summary.md), plus the per-probe `*.shim.jsonl`, `*.out.txt` and marker lists next to it.
**Reproducibility:** three full runs gave the same findings. Timings vary by a few milliseconds.

### Answers to the M1 questions

| # | Question | Answer | Matches the spec? |
|---|---|---|---|
| 1 | Does `npm rebuild --script-shell=<shim>` route every `preinstall`/`install`/`postinstall` through the shim? | **Yes.** All dependency scripts went through the shim, offline, and every marker matched a shim record. The call form is always exactly two arguments: `<shim> -c "<script>"`. | ✅ |
| 2a | Is a `binding.gyp`-only package marked `hasInstallScript` in the lockfile? | **No.** `p-gyp-only` has `hasInstallScript: false` in the v3 lockfile. | ⚠️ Spec D4 anticipated this; the fallback becomes required |
| 2b | Does its implicit `node-gyp rebuild` go through the shim? | **Yes.** It arrives as event `install`, script `node-gyp rebuild`, and compiled successfully offline. | ✅ |
| 3 | Do `file:` tarball dependencies record `hasInstallScript` and `integrity`? | **Yes**, both, so the test seam works. | ✅ |
| 4 | Does `npm rebuild` run the **root project's** lifecycle scripts? | **Yes:** `preinstall`, `install` and `postinstall` (not `prepare`), **mixed in with** the dependencies' scripts rather than after them. `npm ci` runs root scripts *after* all dependencies, and also runs `prepare`. | ❌ The spec assumed not. See change S1. |
| 5 | Are the working directory and `npm_*` variables enough to identify the package? | **Yes.** The working directory is always the package's install folder. `npm_package_name`/`version` matched the lockfile entry for that path in every case, including the nested duplicate `p-parent/node_modules/p-dup@2.0.0` next to the top-level `p-dup@1.0.0`. npm **also passes `npm_package_integrity`**, which matched the lockfile every time (the root gets the string `"null"`), and `npm_package_optional=1` for optional dependencies. | ✅ Stronger than planned. See S6. |
| 6 | Does npm run scripts in parallel? | **Yes.** Up to **10 at once** in `rebuild` and 9 in `ci`. Scripts run in event phases: all `preinstall`, then all `install`, then all `postinstall`. Within a phase there's **no dependency ordering**: `p-child`'s postinstall overlapped its dependent `p-parent`'s in both `ci` and `rebuild`. `--foreground-scripts` makes it run one at a time. | ✅ The spec required a concurrency-safe shim |
| 7a | Does `npm ci --ignore-scripts` run any package code? | **No.** There were no markers and no shim calls, even with `--script-shell` set. | ✅ |
| 7b | Does `npm rebuild` need the network? | **Not when `npm_config_nodedir` points at a Node installation with headers.** Without it, the implicit `node-gyp rebuild` tries to download headers from `nodejs.org` and fails offline. | ⚠️ New requirement. See S5. |
| 8 | What happens when an optional dependency's script fails? | **`npm ci`:** removes that package and succeeds (exit 0). **`npm rebuild`:** treats it as **fatal** (exit 1). | ❌ Fidelity gap. See S3. |

### Unexpected findings

**F1. npm abandons running scripts when it fails.** When the optional dependency failed, `npm rebuild` exited at once. The three parallel `postinstall` scripts kept running as orphans and wrote their markers about 1.5 s **after npm had exited**. npm's own debug log lists them as `unfinished npm timer`. With `--foreground-scripts` (one at a time), npm instead stopped and skipped every remaining script. See S4.

**F2. npm 11.21.3 now has its own install-script allowlist.**
- **What it is:** an `allowScripts` field in `package.json`, managed with `npm approve-scripts` / `npm deny-scripts`, with entries pinned to a version by default.
- **Today it's advisory:** `npm ci` printed "9 packages have install scripts not yet covered by allowScripts".
- **npm's docs say a future release will block unreviewed scripts by default.**
- **`--strict-allow-scripts` already turns it on:** `npm rebuild` then failed with `ESTRICTALLOWSCRIPTS` **before running any script**, so the shim never got a chance.
- **Escape hatch:** `--dangerously-allow-all-scripts` bypasses the check, but it also overrides explicit `false` denials.
- **It's only allow/deny.** It doesn't sandbox anything. That makes it the same model as pnpm's allowlist, and it belongs in the spec's prior-art table. It also creates an **open decision** for guardpm (S8).

**F3.** npm's allowScripts check listed `p-prepare-only` (a `file:` dependency with only a `prepare` script) as having install scripts, but neither `npm ci` nor `npm rebuild` actually ran its `prepare`. This doesn't matter for registry dependencies. It's noted in case M7's inventory is ever compared with npm's own list.

**F4.** npm 11.21.3 warns that `nodedir` and `devdir` are "Unknown env config … will stop working in the next major version of npm". node-gyp itself still read `npm_config_nodedir` correctly. This is a future risk for S5, so M5 (`doctor`) should check that headers exist, and we should re-check when npm 12 ships.

### Spec changes (applied 2026-12-07)

These follow directly from the evidence. All eight are now in [spec.md](spec.md), and the affected milestones (M5, M6, M7, M12–M15, M24, M27) were updated to match. For S8, **option A** was chosen and is recorded as spec **D16**. S3 became spec **D17**.

| ID | Spec section | Change |
|---|---|---|
| **S1** | D3 (phases 3 and 5), D7, D11 | The shim recognises the **root project** (its working directory is the project root) and **skips** its scripts with exit code 0, logging them as `deferred-root`. guardpm still runs root scripts unsandboxed in phase 5, after all dependencies, in npm ci's order including `prepare`. The completeness check ignores root entries. |
| **S2** | D4 | Inventory rule: a package is scripted if `hasInstallScript` is true **or** (after fetch) its folder has a `binding.gyp` **and** its `package.json` has no `preinstall`/`install` script. That second part is npm's documented rule for the implicit `node-gyp rebuild`. The probe only covered a package with no scripts at all, so M7 must also test `binding.gyp` together with a `postinstall`-only package. |
| **S3** | D3, D7, D12 | **Match `npm ci` for optional dependencies.** When the lockfile marks a package `optional` and its script fails *normally*, the shim exits 0 to npm, records `optional-failed`, and guardpm removes that package's folder after the rebuild and reports it. A **violation** (decoy read, denied host, timeout) in an optional dependency is still a hard block. |
| **S4** | D6 | After `npm rebuild` exits, **for any reason**, guardpm kills the outer sandbox (its whole PID namespace) **before** reading results, policy outcomes or the completeness log. Orphaned scripts are a real npm behaviour (F1), not only an attacker technique. |
| **S5** | D6, D8, D12 (`doctor`) | guardpm sets `npm_config_nodedir` to the Node installation prefix whenever `<prefix>/include/node/node.h` exists. Native builds then need **no network grant**. `doctor` reports whether headers are present. If they're missing, native-addon packages need `--net nodejs.org` (documented in the README). F4's deprecation warning is tracked as a risk. |
| **S6** | D7 | The shim's identity check becomes: working directory → inventory path, **and** `npm_package_name`, `npm_package_version` **and `npm_package_integrity`** must all match that path's lockfile entry. |
| **S7** | D11, M27 | Confirmed: up to about 10 scripts run at once, in event phases, with no ordering by dependency. guardpm keeps npm's default parallel mode, because `--foreground-scripts` stops at the first failure and is slower. The M27 stress test should use more than 10 scripted packages. |
| **S8** | Problem Statement table; new decision in D3 | Add npm 11 `allowScripts` to the prior-art table (allow/deny only, no sandbox). **Open decision:** how guardpm treats npm's `allowScripts`. See below. |

### Decision for S8: guardpm and npm's `allowScripts` (decided: option A)

Once npm enforces `allowScripts` (or a user turns on `strict-allow-scripts`), a plain `npm rebuild` inside guardpm fails before any script reaches the shim. guardpm had to pick a stance. **Option A was chosen on 2026-12-07** and is specified in spec D16.

| Option | How it works | Trade-off |
|---|---|---|
| **A. guardpm is the authority, and npm's denials are honoured ✅ chosen** | Always run the inner `npm rebuild` with `--dangerously-allow-all-scripts`. The shim reads only the **explicit `false` denials** from `allowScripts` and skips those packages (exit 0, reported as `denied-by-npm-policy`). npm's *allow* entries are ignored: npm "allowed" doesn't mean "trusted with my secrets", and guardpm's policy decides permissions. | Works the same before and after npm flips its default. Respects a user's deliberate denials. One flag guardpm must always pass. |
| B. guardpm is the only authority | Pass `--dangerously-allow-all-scripts` and ignore `allowScripts` completely | Simplest, but silently runs scripts the user explicitly denied in npm |
| C. Both must agree | A script must be allowed by npm **and** pass guardpm's policy | Two allowlists to maintain, and a confusing double approval for every package |

---

## M2 — sandbox primitives

**Environment:** Ubuntu 24.04.5 on WSL2 (kernel 6.18.58.1), bubblewrap 0.9.0, Landlock ABI 7, Go 1.27.4. AppArmor's user-namespace restriction isn't present on WSL.
**Harness:** [`spike/sandbox-probes/`](../spike/sandbox-probes/README.md), a single static Go binary (`sbxprobe`) that orchestrates on the host and acts as the in-sandbox helper. Run it with `spike/sandbox-probes/run.sh`.
**Raw evidence:** [`spike/sandbox-probes/results/summary.md`](../spike/sandbox-probes/results/summary.md) and `results.json`.
**Reproducibility:** every probe passed in each of the last five full runs. P1b/P1c were added for the last two. Two earlier failures were bugs in the harness itself, both fixed: a `pgrep` pattern that also matched bwrap's own command line, and a third-level bwrap test missing the `/lib64` symlink. Timings varied by less than 1 ms between runs.

Both layers used the flags planned in spec D6/D7: `--unshare-all --die-with-parent --new-session --clearenv`, read-only `/usr` with merged-usr symlinks, and their own `/proc`, `/dev` and `/tmp`.

### Answers to the M2 questions

| # | Question | Answer | Matches the spec? |
|---|---|---|---|
| P1 | Does bwrap start nested inside bwrap with the planned flags, and is the inner sandbox isolated? | **Yes.** The inner sandbox started in about 8 ms. `/mnt`, the real home folder and the outer run folder were all absent, a direct TCP connection failed, and the environment held only `HOME PATH PWD`. | ✅ |
| P1b | Without extra flags, can a script inside the inner sandbox create namespaces? | **Yes.** `unshare -U` worked, and a script could even start **its own bwrap sandbox** inside ours. | ⚠️ New finding. See T3. |
| P1c | With `--unshare-user --disable-userns` on the **inner** sandbox only, does it still start, and are further namespaces blocked? | **Yes, both.** `unshare -U` and a third-level bwrap were both refused. | ✅ New hardening. See T3. |
| P2 | Landlock ABI, host and nested? | **7 and 7.** | ✅ |
| P3a | Landlock execute rules inside a nested sandbox: only `sh`, `node` and the ELF loader allowed | `node` ran. `/usr/bin/cat` and a binary copied into `/tmp` were **denied**. | ✅ |
| P3b/c | Does the ELF loader count as an executed file? | **Yes.** With `node` allowed but not `ld-linux-x86-64.so.2`, node failed with `permission denied`. With the loader allowed, it ran. | ⚠️ Spec D7's list was missing the loader. See T1. |
| P3d | Landlock write rules (write allowed only under `/tmp` and `/dev/null`) | `/tmp` was writable. Writing to the fake home was **denied**. `/dev/null` worked. | ✅ |
| P3e | Write rules on, but `/dev/null` not listed | Writing to `/dev/null` was **denied**, so every `> /dev/null` in a script would fail. | ⚠️ See T2 |
| P3f | Running a shell script inside the package folder (`/tmp/pkg/hello.sh`) | Running it directly was **denied**, because the folder has no execute right. Running it as `sh hello.sh` **worked**. | ⚠️ Design tension. See T6 (open decision). |
| P3g | The same script with execute allowed for the package folder | It runs. | — (an input to T6) |
| P4a | A seccomp filter on the outer sandbox blocking `ptrace` | The inner sandbox still starts, and `ptrace` returns `EPERM` instead of `ESRCH`. | ✅ |
| P4b | A realistic hardening filter on the outer sandbox (ptrace, process_vm_*, keyctl, add_key/request_key, bpf, perf_event_open, userfaultfd, io_uring_*, kexec_*, module loading, iopl/ioperm, swap, reboot, acct, clock setting) | The inner sandbox still starts. `ptrace`, `keyctl` and `io_uring` are all newly blocked compared with the baseline. | ✅ Nesting and hardening are compatible |
| P4c | Control: a typical container profile that blocks `unshare`/`setns`/`clone(CLONE_NEWUSER)`/`clone3` | The inner sandbox **fails**: `bwrap: No permissions to create new namespace, likely because the kernel does not allow non-privileged user namespaces`. | ✅ As expected. See T4 and T5. |
| P5a/b | Host Unix socket → outer run folder → inner sandbox (socket file mounted with `--ro-bind`, or `--bind`) → loopback forwarder → HTTP | **Both work.** The request reached the host server, and the outer run folder stayed invisible to the inner sandbox. A read-only mount doesn't stop `connect()`. | ✅ Keep `--ro-bind` |
| P6a | Decoy read detection: `[ -e ~/.aws/credentials ]` | **No events.** Checking whether a file exists can't be seen by inotify. | ✅ Acceptable: nothing is read |
| P6b | `ls ~/.aws` | Only an `OPEN\|ISDIR` event on the folder. The credentials file itself isn't touched. | ✅ See T7 |
| P6c/d | `cat ~/.aws/credentials`, and node's `fs.readFileSync` | The **host-side** watcher saw `OPEN`, `ACCESS` and `CLOSE_NOWRITE` on the file through both bind mounts, within the 200 ms settle window. | ✅ |
| P7a | A script detaches a process (`setsid … &`) and exits normally | **Nothing is left behind**: the PID namespace killed it. | ✅ |
| P7b | The outer bwrap is killed from the host while scripts run | 2 sandboxed processes before the kill, **0 after**. | ✅ |
| P8a | One bwrap sandbox, `true` | p50 2.8 ms, p95 3.4 ms | — |
| P8b | A fresh outer + inner sandbox | p50 5.3–5.8 ms, p95 6–7 ms | — |
| P8c | Inner sandbox started from inside the outer one (the **real per-script cost**) | p50 2.8–3.1 ms, p95 3.2–4.1 ms | — |
| P8d | Inner sandbox + the Landlock `__exec` wrapper | p50 4.3–4.6 ms, p95 4.9–5.6 ms | ✅ About 10× under the benchmark target (p50 < 50 ms, p95 < 150 ms) |

**Still unverified:** all of the above on GitHub's `ubuntu-24.04` runner, where AppArmor's restriction **is** active. That's M3.

### Spec changes T1–T7 (applied 2026-12-07)

All seven are now in [spec.md](spec.md): D5, D7, D10, D12, Out of Scope, and the test fixtures. The affected milestones (M5, M11, M16, M17) were updated to match. For T6, **option A** was chosen: a new `execOwnFiles` permission, off by default.

| ID | Spec section | Change |
|---|---|---|
| **T1** | D7 (program list), M17 | The Landlock execute allowlist is built from **resolved real paths** at run time, because Landlock rules attach to the actual files (e.g. `/bin/sh` → `/usr/bin/dash`). It **always includes the ELF loader** (`/lib64/ld-linux-x86-64.so.2`, resolved). `buildTools` must also cover npm's `node-gyp` launcher script (`<npm>/bin/node-gyp-bin/node-gyp`, a `sh` script) and `node-gyp` itself, because M1 showed npm runs the implicit build through them. |
| **T2** | D7 (writes), M17 | When Landlock write rules are on, `/dev/null` is always in the write allowlist. |
| **T3** | D7 (inner sandbox flags), M11 | The **inner** sandbox adds `--unshare-user --disable-userns`. Without it a script can create namespaces and even its own sandbox (P1b). That's harmless to containment, but needless attack surface. With it, both are refused (P1c). The **outer** sandbox must still allow user namespaces (D6 is unchanged). |
| **T4** | Post-MVP seccomp milestone | The P4b list is a known-good starting filter for the **outer** sandbox. Namespace syscalls can't be blocked there (P4c), and they don't need to be, because T3 blocks them for scripts. The inner sandbox can take the same list. |
| **T5** | D12 (`doctor`), M5 | The bwrap error "No permissions to create new namespace…" appears both for Ubuntu's AppArmor restriction **and** for a seccomp profile that blocks `clone(CLONE_NEWUSER)`, such as running guardpm inside a Docker container with the default profile. `doctor` must tell them apart: check `kernel.apparmor_restrict_unprivileged_userns`, check `Seccomp:` in `/proc/self/status`, and look for container markers. Then it can suggest the right fix. |
| **T6** | D7 (programs), D5 (permissions), M16/M17 | **Open decision:** whether a package may run executable files from its **own** folder. See below. |
| **T7** | D10 (decoy detection) | Confirmed: reading a decoy file is seen from the host, through both bind mounts. Checking that a file exists isn't seen, which is fine because nothing is read. **Listing** a decoy folder (`ls ~/.aws`) is seen as a folder open. The spec doesn't block it; record it in the report as `listed decoy folder` (informational). |

### Decision for T6: running files from the package's own folder (decided: option A)

Some packages' install scripts run a file they ship, such as `"install": "./scripts/install.sh"` or a prebuilt helper binary. Under Landlock, that needs the execute right on the package's own folder (P3f/P3g). Granting it also lets a package run **any binary it shipped in its tarball or downloaded during install**, which is what spec D7 currently promises to prevent. `node install.js` and `sh ./script.sh` work without it.

| Option | How it works | Trade-off |
|---|---|---|
| **A. Off by default, grantable per package ✅ chosen** | New permission `execOwnFiles` (`guardpm approve <pkg> --exec-own`) allows execute **only** inside that package's own folder. The report flags packages that have both `execOwnFiles` **and** network access, since that pair can download and run a binary. | Keeps D7's promise for the 95%+ of scripted packages that don't need it. Packages that do need it fail clearly at first install with "tried to execute `<file>`", and the grant is visible in review. One more permission type. |
| B. Always allowed for the package's own folder | Every inner sandbox gets execute on its own folder | Most compatible. But dropped or downloaded binaries can always run; only the filesystem view, network and environment rules still contain them. |
| C. Never allowed | Packages that run their own files just fail | Simplest and strictest, but there's no way to make such a package work short of patching it. |

---

## M3 — CI run and go/no-go

**Workflow:** [`.github/workflows/spike-probes.yml`](../.github/workflows/spike-probes.yml). It runs the M1 and M2 probes plus [`spike/ci/diagnose.sh`](../spike/ci/diagnose.sh) on GitHub-hosted runners. Actions are pinned to commit SHAs, and `sudo` is used only to apt-install bubblewrap. Node is 26.14.0 and Go 1.27.4, as on WSL.

### Run 1 (2026-12-07, run 47837949247, commit 3a99a0c)

Evidence: [`spike/ci/results/run-1/`](../spike/ci/results/run-1/), with the diagnostics, M2 summary and JSON, and M1 summary per OS.

| | ubuntu-24.04 (target) | ubuntu-22.04 (comparison) |
|---|---|---|
| Image / kernel | ubuntu24 20261129.29.1 / 7.0.0-1020-azure | ubuntu22 20261129.378.1 / 6.8.0-1073-azure |
| `kernel.apparmor_restrict_unprivileged_userns` | **1**, with the AppArmor module enabled | 0 |
| AppArmor profile for bwrap on the image | **none** (only `lxc-usernsexec` and `unprivileged_userns`) | none (not needed) |
| bubblewrap from apt | 0.9.0 | **0.6.1** |
| Landlock ABI | 8 | 4 |
| `unshare -U` with no bwrap | works | works |
| **One level of bwrap with `--unshare-all`** | ❌ **`bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted`** | ✅ |
| M2 probes | 17 failures, all caused by the line above: no sandbox could start | **All pass except P1c**: bwrap 0.6.1 has no `--disable-userns` (it was added in 0.8.0) |
| M1 npm probes | npm behaved exactly as on WSL. Only the probes that wrap npm in bwrap (to cut the network) failed, for the same reason. | Same as WSL. npm ran at most 3 scripts at once on this 4-vCPU runner (10 on WSL). |

**What this means:**
- **The problem isn't nesting.** On 24.04 with the restriction active, an unconfined, unprivileged process *can* create a user namespace (`unshare -U` works). But AppArmor then puts it under the `unprivileged_userns` profile, which removes its capabilities inside the namespace.
- bwrap's very first privileged step, configuring loopback in its new network namespace, is refused. Mounting would be refused too.
- So **no bwrap sandbox of any depth works there without an AppArmor change.** The broker fallback (D13) wouldn't help, because it still needs one level of bwrap.
- Ubuntu's documented remedy is an AppArmor profile that grants the specific program the `userns` permission. Run 2 tests exactly that: `guardpm-bwrap` (then at `spike/ci/apparmor/`; moved unchanged to [`packaging/apparmor/guardpm-bwrap`](../packaging/apparmor/guardpm-bwrap) in M4), scoped to `/usr/bin/bwrap` and loaded with `apparmor_parser`. That's the only extra `sudo`, and it runs only in a separate `bwrap-profile` variant.

**Harness bugs found in run 1, all fixed before run 2:**
- `diagnose.sh` reported failed steps as "ok": it checked the exit status of `tr` rather than bwrap. Its labels in run 1 are therefore wrong, but the error text it printed is accurate.
- On 24.04, P7a and P8d "passed" even though no sandbox ever started, and some INFO probes drew conclusions from runs that never started.
- A new **P0 preflight** now stops with one clear failure when the outer sandbox can't start at all.

### Run 2 (2026-12-07, run 47841211679, commit 5c2644a)

Evidence: [`spike/ci/results/run-2/`](../spike/ci/results/run-2/), one folder per variant. This run used the fixed harness, with the P0 preflight and the corrected `diagnose.sh`.

| Variant | Result |
|---|---|
| **ubuntu-24.04 + `guardpm-bwrap` AppArmor profile** | ✅ **All 28 probes pass.** One level, nesting, `--disable-userns`, Landlock ABI 8 exec and write rules, seccomp hardening with nesting, socket forwarding, host inotify, and teardown. Inside the nested sandbox the process reports the profile `guardpm-bwrap (unconfined)`, so the same profile covers the inner bwrap too. Per-script cost is p50 3.3 ms, p95 3.6 ms. The M1 npm probes match 22.04 exactly. |
| ubuntu-24.04 as shipped | ❌ P0: `bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted`, the same as run 1. With the fixed script, every diagnostics step after `unshare -U` now correctly shows `FAILED`. |
| ubuntu-22.04 | ✅ All pass except **P1c**: `bwrap: Unknown option --disable-userns` (bwrap 0.6.1). |

**Additional confirmation of M1 F1 and S3:** on these 4-vCPU runners npm ran at most 3 scripts at once. When the optional dependency's script failed, `npm rebuild` aborted before `p-parent` and the nested `p-dup@2` ever ran. On WSL, with 10 at once, they had already started. Which scripts run before npm gives up therefore depends on the machine. That's why the shim must turn an optional dependency's failure into exit 0 (spec D17) rather than let npm abort.

### Go/no-go: **GO for the nested design**

- Nesting worked on **every** host where one level of bwrap worked.
- The only failure, `ubuntu-24.04` as shipped, happens at the **first** level, so the broker fallback (D13) wouldn't fix it.
- A small AppArmor profile does fix it (run 2).

That leaves two conditions for the spec, which were decisions:

### Decisions U1 and U2 (decided 2026-12-07: option A for both, now spec D18)

**U1. How guardpm gets the AppArmor permission on Ubuntu 23.10+/24.04+**

This applies to GitHub's `ubuntu-24.04` runner and to Ubuntu 24.04 desktops. It doesn't apply to WSL, Debian, Fedora or Ubuntu 22.04.

| Option | How it works | Trade-off |
|---|---|---|
| **A. A one-time `sudo guardpm setup` ✅ chosen** | `doctor` detects the restriction and prints the exact fix. `guardpm setup`, run once with sudo, installs and loads the tested profile, which grants only the `userns` permission and only to `/usr/bin/bwrap`. On CI that's one extra workflow step next to installing bubblewrap. guardpm never escalates privileges by itself and never falls back to running unsandboxed. | One privileged step per machine, the same kind as `apt install bubblewrap`. It lets **any** local program use bwrap to get capable user namespaces, which is the default situation on Debian, Fedora, older Ubuntu and WSL. Spec user story 32 changes from "without sudo" to "with one documented setup step". |
| B. Documentation only | No `setup` command. The README and `doctor` show the profile and the two commands to install it by hand. | Less code, but more friction and more chance of mistakes when copying by hand |
| C. Turn the restriction off with `sysctl` | `sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0` | **Not recommended:** it weakens the whole machine, not just bwrap, and goes against the spike's own rules. |

**U2. bubblewrap older than 0.8.0** (e.g. 0.6.1 on Ubuntu 22.04), which lacks `--disable-userns`

| Option | How it works | Trade-off |
|---|---|---|
| **A. Degrade with a warning ✅ chosen** | The inner sandbox runs without `--disable-userns`, and both `doctor` and the report say the hardening is unavailable. Run 2 showed everything else works on 0.6.1. | Containment is unchanged: `--disable-userns` is extra hardening (spec D7, M2 T3), not part of what keeps scripts away from secrets. |
| B. Require 0.8.0 or newer | `doctor` fails, and guardpm refuses to run | Ubuntu 22.04's packaged bwrap becomes unsupported, so those users must install a newer bwrap from elsewhere |
