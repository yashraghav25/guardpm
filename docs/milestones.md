# guardpm — MVP Milestones

Companion to [spec.md](spec.md). Benchmarks come after M28 and are in [benchmarks.md](benchmarks.md).

## How we work

- **One milestone = one commit.** Claude implements a milestone, then stops and hands over a ready-to-paste commit message (Conventional Commits). You review, commit and push. Claude starts the next milestone only when you say so.
- **No artificial line caps.** Code is written at normal quality. Milestones are kept small by slicing finely, not by squeezing code.
- **Every commit builds and passes its tests** on its own (`go vet`, unit tests, and integration tests on WSL).
- **Vertical slices:** where possible, each milestone makes something work end-to-end that you can demo or verify, rather than adding one layer in isolation.
- Each milestone lists **Blocked by** (what must be committed first), **Delivers** (what works afterwards), **Acceptance criteria**, **Review focus** (where to look hardest), and a **provisional commit title**. The final commit message is given when the milestone is ready.

## Overview

| # | Milestone | Blocked by | Phase |
|---|---|---|---|
| M0 | Design docs and project skills | — | Docs |
| M1 | Spike: npm behaviour probes | M0 | Spike |
| M2 | Spike: sandbox primitives on WSL | M0 | Spike |
| M3 | Spike: CI run and go/no-go | M1, M2 | Spike |
| M4 | Go module skeleton, `version`, CI workflow | M3 | Foundation |
| M5 | `guardpm doctor` | M4 | Foundation |
| M5b | `sudo guardpm setup` (AppArmor profile for restricted hosts) | M5 | Foundation |
| M6 | Test fixtures and end-to-end harness | M4 | Foundation |
| M7 | Lockfile inventory and `ci --plan` | M6 | Inventory |
| M8 | Fetch phase: preflight and `npm ci --ignore-scripts` | M5, M7 | Inventory |
| M9 | Policy file: load, validate, save | M4 | Policy |
| M10 | Decision engine: statuses in `--plan` | M7, M9 | Policy |
| M11 | Inner sandbox: filesystem view, clean environment, limits | M6 | Sandbox |
| M12 | Outer sandbox running `npm rebuild` with a pass-through shim | M8, M11 | Sandbox |
| M13 | Shim starts per-package inner sandboxes | M10, M12 | Sandbox |
| M14 | Run log and completeness check | M13 | Sandbox |
| M15 | Outcomes: auto-pin, re-pin, prune, `--frozen-policy` | M14 | Policy |
| M16 | `guardpm approve` | M15 | Policy |
| M17 | Landlock program restrictions and `buildTools` | M16 | Permissions |
| M17b | Wider default program list (harmless system tools) | M17 | Permissions |
| M17c | Per-package program grants (`approve --allow-program`) | M17b | Permissions |
| M18 | Filtering proxy (standalone) | M4 | Network |
| M19 | Network wired into the sandboxes; `--net` grants | M16, M18 | Permissions |
| M20 | Environment variable grants | M16 | Permissions |
| M21 | Decoy homes and decoy environment tokens | M13 | Decoys |
| M22 | Decoy watcher: warnings, hard blocks, kill switch | M21, M15 | Decoys |
| M23 | Canary scanning in the proxy | M19, M22 | Decoys |
| M24 | Root project scripts (unsandboxed phase) | M15 | Pipeline |
| M25 | Full report and `--json` | M23, M24 | UX |
| M26 | `guardpm install <pkg>` | M25 | UX |
| M27 | Concurrency, interrupts and cleanup hardening | M26 | Hardening |
| M28 | README, CI usage guide, known limitations | M27 | Docs |
| ~~M13-B / M13-C~~ | Broker fallback. **Not needed: M3 = GO nested.** Kept below for reference only. | — | — |

Some work can happen in any order: M9 and M18 depend only on M4, and M11 only on M6. The table order is the recommended order.

---

## M0 — Design docs and project skills ✅

**Blocked by:** none.
**Delivers:** the agreed design in the repo, before any code.

- [x] `docs/spec.md`, `docs/milestones.md`, `docs/benchmarks.md`
- [x] `.claude/skills/` (grill-me, grilling, to-spec, to-tickets) with `SOURCE.txt` recording where they came from
- [x] A `.gitignore` for Go build output

**Review focus:** do the spec's decisions D1–D15 match what we agreed?
**Provisional commit:** `docs: add MVP spec, milestones and benchmark plan`

---

## Spike phase (M1–M3)

Spike code lives in `spike/` and is **throwaway**. It's kept in git as evidence, but product code never imports it. Results go into `docs/spike-results.md` and the tables in spec D1/D13.

### M1 — Spike: npm behaviour probes ✅

**Status:** done 2026-12-07. Findings S1–S8 are applied to the spec (see [spike-results.md](spike-results.md#m1--npm-behaviour-probes)). One extra acceptance item was added during the spike: the `--strict-allow-scripts` and no-`nodedir` probes.

**Blocked by:** M0.
**Delivers:** evidence for every npm behaviour the hybrid relies on.

Probe projects use local `file:` tarball packages whose scripts just record what they see. A recording shim stands in for guardpm and logs its arguments, working directory, environment and timing.

- [x] `npm rebuild --script-shell=<shim>` routes **every** `preinstall`, `install` and `postinstall` script through the shim, and shows the exact form of the call (e.g. `<shim> -c "<cmd>"`)
- [x] A package with **only a `binding.gyp`**: is it marked `hasInstallScript` in the lockfile? Does its implicit `node-gyp rebuild` go through the shim?
- [x] `file:` tarball dependencies record `hasInstallScript` and `integrity` in the lockfile (this confirms the test seam)
- [x] Does `npm rebuild` run the **root project's** own lifecycle scripts? (The spec assumes not.)
- [x] Which working directory and `npm_*` variables the shim receives, and whether they're enough to identify the package (D7)
- [x] Does npm run scripts **in parallel**? Record the overlap observed.
- [x] Does `npm ci --ignore-scripts` run any package code at all? Does `npm rebuild` need network or registry access?
- [x] Behaviour when an optional dependency's script fails
- [x] Results recorded in `docs/spike-results.md`

**Review focus:** whether each finding is backed by an actual probe log, not an assumption.
**Provisional commit:** `spike: probe npm script routing through script-shell`

### M2 — Spike: sandbox primitives on WSL ✅

**Status:** done 2026-12-07. Findings T1–T7 are applied to the spec, with option A for T6 (`execOwnFiles`); see [spike-results.md](spike-results.md#m2--sandbox-primitives). Extra probes were added during the spike: `--disable-userns` on the inner sandbox, write rules and `/dev/null`, and scripts in the package folder.

**Blocked by:** M0 (can run alongside M1).
**Delivers:** evidence that every sandbox building block works **combined, the way the spec uses them**.

- [x] Nested bwrap with the planned flags (`--unshare-all`, `--die-with-parent`, `--new-session`, `--clearenv`, its own `/proc`) on both layers
- [x] Landlock ABI confirmed by syscall, and an **execute restriction applied inside a nested bwrap** blocks a binary that isn't allowed while `node` and `sh` still work (a tiny throwaway Go program)
- [x] Landlock execute rules versus the ELF loader and shared libraries: does allowing `node` but not `/lib` break `node`?
- [x] A minimal **seccomp filter on the outer sandbox** (blocking e.g. `ptrace`) still allows the inner bwrap to start
- [x] A Unix socket bind-mounted through **both** layers is reachable from the inner sandbox through a loopback forwarder
- [x] **inotify on the host** sees a read of a bind-mounted decoy file done from inside the inner sandbox
- [x] Killing the outer sandbox kills background processes started inside the inner one (PID namespaces)
- [x] Startup time of an outer plus inner sandbox (p50 and p95 over 100 runs)
- [x] Results recorded in `docs/spike-results.md`

**Review focus:** the Landlock + nesting result and the seccomp + nesting result. These decide the D7 fallback.
**Provisional commit:** `spike: verify nested bwrap, landlock, seccomp and inotify on WSL`

### M3 — Spike: CI run and go/no-go ✅

**Status:** done 2026-12-07, **GO nested**. It took three commits (workflow → run-1 evidence plus the AppArmor experiment → verdict) and two CI runs. On `ubuntu-24.04` as shipped, even one level of bwrap fails because of AppArmor. A `userns` profile for bwrap fixes it, and decisions U1/U2 became spec D18. See [spike-results.md](spike-results.md#m3--ci-run-and-gono-go).

**Blocked by:** M1, M2.
**Delivers:** the go/no-go decision.

- [x] A GitHub Actions workflow runs the M1 and M2 probes on `ubuntu-24.04` **without sudo or sysctl changes** (you create the GitHub repo and push). Sudo was used only for apt and, in the one experiment variant, to load the AppArmor profile. No sysctl changes.
- [x] If nesting fails there, record the exact error and the AppArmor state, and test whether `bwrap`'s own AppArmor profile changes the outcome
- [x] Spec D1's table is filled in for the CI column, and D13's "Spike outcome" is set to **GO nested**, **GO broker** or **NO-GO**, with reasons
- [x] If the outcome is GO broker: milestones M13-B and M13-C replace M13 (see the end of this file). *Not needed: the outcome is GO nested.*

**Review focus:** the decision paragraph in the spec.
**Provisional commit:** `spike: run sandbox probes on GitHub Actions and record go/no-go`

---

## Foundation (M4–M6)

### M4 — Go module skeleton, `version`, CI workflow ✅

**Status:** done 2026-12-07 (commit e09e080). CI run 47844875454 is green: unit, integration on ubuntu-24.04 (profile loaded) and on ubuntu-22.04 (bwrap 0.6.1, U2 skip path).

**Blocked by:** M3.
**Delivers:** a building, tested binary and CI from day one.

- [x] A Go module with a `cmd/guardpm` entry point and an `internal/` package layout matching spec D15. Only packages that are actually used exist.
- [x] `guardpm version` and `guardpm help`. Unknown commands exit with code 2.
- [x] The exit-code constants from D12
- [x] A GitHub Actions workflow with a **unit** job (`go vet`, `go test ./...`) and an **integration** job (`-tags integration`, installs bubblewrap) on `ubuntu-24.04` **and** `ubuntu-22.04`. sudo is used only for apt, and on 24.04 to load the `guardpm-bwrap` AppArmor profile (spec D18). Until M5b ships `guardpm setup`, the workflow loads the profile file from the repo with `apparmor_parser`. Actions are pinned to commit SHAs, as in the spike workflow.
- [x] The AppArmor profile moves from `spike/ci/apparmor/` to a product location (e.g. `packaging/apparmor/guardpm-bwrap`), unchanged. That's the file M5b embeds.
- [x] The spike workflow is removed or limited to manual runs (`workflow_dispatch`), so spike probes no longer run on every push
- [x] A `Makefile` (or `justfile`) with `build`, `test` and `test-integration`

**Review focus:** the package layout. It's hard to change later.
**Provisional commit:** `feat: scaffold guardpm CLI with version command and CI`

### M5 — `guardpm doctor` ✅

**Status:** done 2026-12-07 (commit 6b11819). CI run 47847546742 is green. doctor reports all ✅ on ubuntu-24.04 (AppArmor restriction active, profile loaded, Landlock ABI 8) and ⚠️ only for inner hardening on ubuntu-22.04 (bubblewrap 0.6.1, U2).

**Blocked by:** M4.
**Delivers:** users can check whether their machine is supported.

- [x] Checks: Linux, kernel version, bwrap present and its version, unprivileged user namespaces, **nested** namespaces, AppArmor restriction state, Landlock ABI, node and npm found (and not under `/mnt`), **Node headers at `<node prefix>/include/node/node.h`** (spec D6, M1 S5), not running as root, current project not under `/mnt`
- [x] When namespace creation fails, report **which cause**: AppArmor restriction, a seccomp filter (the `Seccomp:` line in `/proc/self/status`), or running in a container. Each needs a different fix, and bwrap's error message is identical for all of them (M2 P4c, spec D12).
- [x] **Functional check first** (spec D18): start a minimal one-level and nested bwrap. If it fails while `kernel.apparmor_restrict_unprivileged_userns=1`, the fix shown is "run `sudo guardpm setup` once". Without root, doctor can't read the loaded AppArmor profiles, so it tests behaviour instead.
- [x] bubblewrap older than 0.8.0 gives a ⚠️ **warning**, not a failure: "inner-sandbox namespace hardening unavailable" (D18, U2)
- [x] Each check prints ✅, ⚠️ or ❌ and, when it fails, **how to fix it**. Exit code 0 when nothing failed (warnings allowed), 2 otherwise.
- [x] Integration test on WSL and CI (24.04 with the profile, and 22.04). Unit tests for message formatting, with checks faked, including the CI run-1 case "restriction on, no profile".

**Review focus:** the fix-it messages, which are the first thing new users read.
**Provisional commit:** `feat(doctor): check sandbox prerequisites with fix-it hints`

### M5b — `sudo guardpm setup` ✅

**Status:** done 2026-12-07 (commit 8cecd33). CI run 47851774767 is green. On ubuntu-24.04 the full cycle ran on the real restricted runner: setup installs, doctor passes, `--uninstall` removes, doctor fails with the AppArmor cause and the `sudo guardpm setup` fix, setup reinstalls (then is idempotent), doctor passes. On ubuntu-22.04 setup reports "not needed" and changes nothing.

**Blocked by:** M5.
**Delivers:** Ubuntu 23.10+/24.04+ users, and GitHub's `ubuntu-24.04` runner, can enable guardpm with one documented command (spec D18, U1).

- [x] The profile from `packaging/apparmor/guardpm-bwrap` is embedded in the binary (`go:embed`). The installed file is byte-for-byte the CI-tested profile, apart from the bwrap path if it differs.
- [x] Without root: refuse, and show the exact `sudo` command. The only command that accepts root.
- [x] Not needed (AppArmor off or restriction `0`): print "not needed" and change nothing
- [x] Needed: print the profile and the exact commands, write `/etc/apparmor.d/guardpm-bwrap`, run `apparmor_parser -r`, then tell the user to run `guardpm doctor` as their normal user. Running it again is harmless.
- [x] `--uninstall`: `apparmor_parser -R` and remove the file
- [x] bwrap isn't at `/usr/bin/bwrap`: the profile names the real path, with a "not tested on this path" note
- [x] Tests: unit tests for the decision logic with the system faked; a CI integration test on `ubuntu-24.04` running `sudo guardpm setup`, then `guardpm doctor` passing as the runner user, then `--uninstall`, then `doctor` showing the fix again. The CI workflow switches from `apparmor_parser` to `sudo ./guardpm setup`.

**Review focus:** this is the only privileged code path. Check what it writes and runs, and that it can't be pointed at other files.
**Provisional commit:** `feat(setup): install the bwrap AppArmor profile on restricted hosts`

### M6 — Test fixtures and end-to-end harness ✅

**Status:** done 2026-12-07 (commit 5b4b528). CI run 47860445500 is green on both runners: --ignore-scripts smoke, the unsandboxed positive control (every fixture does what it claims, all canaries reach the loopback sink) and the probe's loopback guard. 23 fixtures: 11 benign, 10 hostile, plus an upgrade pair.

**Blocked by:** M4.
**Delivers:** the test seam every later milestone uses.

- [x] Fixture package sources (spec, Testing Decisions): the benign set plus the hostile probes, each script writing a **marker file** to show what it managed to do. Reuse the M1 spike's approach (`record.js` markers, `npm pack --ignore-scripts`, a lockfile from `npm install --package-lock-only --ignore-scripts`), rewritten as test helpers. Never import from `spike/`.
- [x] A helper that packs fixtures into tarballs and builds fixture **projects** (`package.json` plus a lockfile generated with `npm install --package-lock-only --ignore-scripts`)
- [x] A loopback-only test HTTP server for fake download hosts and the exfiltration sink. It records every request it receives.
- [x] An end-to-end helper: run the built `guardpm` binary in a fixture project and capture the exit code, stdout/stderr, the JSON report (once it exists), the policy file and the markers
- [x] A smoke test proving a fixture project installs with plain `npm ci --ignore-scripts`

**Review focus:** that the hostile fixtures can only ever send data to the loopback sink.
**Provisional commit:** `test: add fixture packages, project builder and e2e harness`

---

## Inventory and fetch (M7–M8)

### M7 — Lockfile inventory and `ci --plan` ✅

**Status:** done 2026-12-07 (commit 1dad986). CI run 47862679525 is green on both runners. Also clarified spec D4/D14: `file:` tarballs are allowed anywhere (integrity-pinned); `file:` folder links are refused.

**Blocked by:** M6.
**Delivers:** `guardpm ci --plan` lists which packages have install scripts.

- [x] Parse lockfile v2 and v3 `packages` entries into inventory items (path, name, version, integrity, optional, scripted)
- [x] The `binding.gyp` rule from spec D4: scripted if `hasInstallScript`, **or** `binding.gyp` is present with no `preinstall`/`install` script. M1 showed the lockfile flag is `false` for `binding.gyp`-only packages. Tests must cover `binding.gyp`-only, `binding.gyp` + `postinstall`, and `binding.gyp` + `install` (no implicit step).
- [x] Read explicit `false` denials from the root `package.json`'s `allowScripts` (spec D16). `--plan` shows those packages as `denied-by-npm-policy`.
- [x] Refusals with exit code 2 and clear messages: missing lockfile, v1 lockfile, workspaces, git, remote tarball, or `file:` folder links (D14, as clarified in M7)
- [x] `guardpm ci --plan` prints the scripted packages and runs nothing
- [x] Table-driven unit tests over sample lockfiles, plus one end-to-end test on a fixture project

**Review focus:** the refusal rules, which are a security boundary.
**Provisional commit:** `feat(lockfile): inventory scripted packages and add ci --plan`

### M8 — Fetch phase ✅

**Status:** done 2026-12-07 (commit ed0c6c5). CI run 47870395016 is green on both runners: all 22 fixtures installed with no script running, even with .npmrc and the environment set to re-enable scripts. On ubuntu-22.04 the preflight prints the old-bubblewrap warning and continues (U2). Mutation-checked: removing the --ignore-scripts guard makes the end-to-end test fail.

**Blocked by:** M5, M7.
**Delivers:** `guardpm ci` downloads and lays out packages with no package code running.

- [x] Preflight: the `doctor` checks reused, plus refusing root, `/mnt` and a symlinked `node_modules`
- [x] Run `npm ci --ignore-scripts` on the host and show npm's output. A failing npm gives exit code 2 with npm's message.
- [x] *Intermediate state, stated in the output:* "N packages have install scripts. Running them is not implemented yet." Exit code 1.
- [x] End-to-end test: a hostile fixture's marker is **not** created, proving no script ran

**Review focus:** that there's no path where `npm ci` runs without `--ignore-scripts`.
**Provisional commit:** `feat(ci): fetch dependencies with scripts disabled`

---

## Policy (M9–M10)

### M9 — Policy file ✅

**Status:** done 2026-12-07 (commit c9b7623). CI run 47873508690 is green. The hand-written canonical golden file round-trips byte for byte, and a shuffled equivalent normalizes to it. The host, env-name and package-name rules live here for approve (M16) and the proxy (M18) to reuse.

**Blocked by:** M4.
**Delivers:** reading and writing `guardpm.policy.json` safely.

- [x] Data model from spec D5. Validation errors point at the offending field. Unknown fields are rejected.
- [x] Stable save: sorted keys, two-space indent, trailing newline. Loading and saving unchanged gives identical bytes.
- [x] Operations: add pin, prune pins, merge grants (for `approve`)
- [x] Golden-file tests for formatting, and tests for validation errors

**Review focus:** strict validation. A typo in a permission name must fail, not be silently ignored.
**Provisional commit:** `feat(policy): load, validate and save guardpm.policy.json`

### M10 — Decision engine ✅

**Status:** done 2026-12-07 (commit 9eb30bb). CI run 47876076796 is green. The upgrade fixture pair shows as `changed from 1.0.0`, running under 1.0.0's grants only. Decision made while building it: a name with a failed or unrun package keeps all its pins, so a blocked upgrade's approval survives for `approve`. Mutation-checked: treating any approved name as approved fails 7 unit tests and the end-to-end test.

**Blocked by:** M7, M9.
**Delivers:** `guardpm ci --plan` shows each scripted package's **status** (approved, changed or new) and its **effective permissions**.

- [x] A pure function: inventory plus policy → per-item status and permissions (D5 table)
- [x] A pure function: run outcomes → policy changes (auto-pin, re-pin, prune), used later in M15
- [x] The outer sandbox's union permissions
- [x] Exhaustive table-driven tests, including the same name at two versions and an integrity change with the same version

**Review focus:** the "changed" branch. It's the core upgrade defence.
**Provisional commit:** `feat(decide): compute package status and effective permissions`

---

## Sandbox core (M11–M14)

### M11 — Inner sandbox ✅

**Status:** done 2026-12-07 (commit 17eef6e). CI run 47878274128 is green. On both runners the hostile fixtures run directly inside the inner sandbox are contained: home, /mnt, other packages, background processes and the time bomb. On ubuntu-22.04 it degrades without --disable-userns (U2). Beyond the spike: the sandbox root is remounted read-only, so only the package folder and /tmp are writable. Mutation-checked: a writable node_modules fails the unit and end-to-end tests.

**Blocked by:** M6.
**Delivers:** a script can run inside the inner sandbox directly, without npm, with the D7 filesystem view and the D9 clean environment. No Landlock, network or decoys yet.

- [x] The `sandbox` module turns permissions and paths into bwrap arguments (pure, unit-tested)
- [x] The internal `__exec` helper. For now it only sets up the environment and runs `sh -c`.
- [x] Timeout with whole-sandbox kill, and `--die-with-parent`
- [x] Integration property tests with hostile probes run **directly in the sandbox**: `reads-real-home`, `reads-mnt` and `writes-outside-own-dir` fail; `writes-own-dir` and `reads-own-deps` succeed; `forks-background` leaves no process behind; `exceeds-timeout` is killed
- [x] The inner sandbox uses `--unshare-user --disable-userns` (spec D7, M2 T3). A probe script that tries `unshare -U` or starts its own `bwrap` fails. With bubblewrap older than 0.8.0 the flag is left out and a warning is recorded for the report (D18, U2). An integration test on `ubuntu-22.04` covers this path.
- [x] Reuse the M2 spike's mount layout (`spike/sandbox-probes/sandbox.go`) as the reference, rewritten as product code. Never import from `spike/`.

**Review focus:** the mount list. Anything mounted is visible to malware.
**Provisional commit:** `feat(sandbox): run scripts in an inner bwrap sandbox`

### M12 — Outer sandbox and pass-through shim ✅

**Status:** done 2026-12-08 (commit f8ad16a). CI run 47902641849 is green on both runners; it was started by hand because GitHub created no run for the push. `guardpm ci` runs `npm rebuild` inside the outer sandbox: with canaries in the environment and home, nothing reaches the host, native addons build offline, and nothing outlives a failed rebuild. Found along the way: both sandboxes need /etc/alternatives (cc and friends are symlinks through it). Mutation-checked: removing the outer PID namespace fails the teardown test.

**Blocked by:** M8, M11.
**Delivers:** `guardpm ci` runs **all dependency scripts inside the outer sandbox** through `npm rebuild --script-shell`. The shim runs each script directly, with no inner sandbox yet. Benign fixture projects now install fully.

- [x] Outer sandbox mounts from D6, including the minimal npm user config and cache in the run folder, and `npm_config_nodedir` when Node headers exist
- [x] `npm rebuild` is always called with `--dangerously-allow-all-scripts` (spec D16)
- [x] The `__shim` subcommand. Pass-through only at this stage, except that it refuses any argument shape other than `-c <script>`, and **skips root project scripts** (`deferred-root`, spec D7). *Intermediate state:* root scripts don't run at all until M24, and the output says so.
- [x] **The outer sandbox is killed as soon as npm exits**, success or failure, before anything is read (spec D6, M1 finding F1). Test: a failing script alongside a slow one leaves no process running afterwards.
- [x] End-to-end tests: benign fixtures work, including `native-addon` with the network off; `reads-real-home` and `reads-mnt` fail at the outer layer
- [x] Exit code 0 on success, and the intermediate message from M8 removed

**Review focus:** the D6 "never mounted" list, and the teardown after npm exits.
**Provisional commit:** `feat(ci): run npm rebuild inside an outer sandbox via script-shell`

### M13 — Per-package inner sandboxes ✅

**Status:** done 2026-12-08 (commit 64636de). CI run 47906925022 is green on both runners (nested inner sandboxes on ubuntu-24.04 with bwrap 0.9.0, and on ubuntu-22.04 with 0.6.1 without `--disable-userns`). The run plan (`plan.json`) is mounted read-only over the run folder. The shim identifies each package by install path, cross-checked with npm's variables. Found along the way:
- nested `node_modules` must stay read-only inside a package's sandbox
- scripts need npm's per-script PATH for `node-gyp` (spec D7/D9 updated)
- npm hides the output of scripts that succeed, so the shim's skip and defer messages surface only with M14's run log

Mutation-checked: removing the name, version or integrity check, looking packages up by folder name, running denied packages, and making the plan or nested packages writable all fail tests.

**Blocked by:** M10, M12.
**Delivers:** each script now runs in **its own inner sandbox** with its own permissions (deny-all for now, since grants arrive later).

- [x] The shim identifies the package from its working directory against the inventory, cross-checked with `npm_package_name`, `npm_package_version` **and `npm_package_integrity`** (spec D7). A mismatch or an unknown package means it refuses.
- [x] Packages denied in npm's `allowScripts` are skipped (`denied-by-npm-policy`, spec D16)
- [x] The run folder prepared before phase 3 holds the inventory and the effective permissions, read-only to the shim
- [x] End-to-end tests: `writes-outside-own-dir` (writing into another package) now fails; a fake `npm_package_name` or `npm_package_integrity` is refused; a denied package's marker is never created

**Review focus:** package identification. Getting the wrong identity means getting the wrong permissions.
**Provisional commit:** `feat(shim): launch a per-package inner sandbox for each script`

### M14 — Run log and completeness check ✅

**Status:** done 2026-12-08 (commit 7433e08). CI run 47909705026 is green on both runners: 18 install scripts of 17 packages checked against the run log in the main end-to-end run. The rules are recorded in spec D11:
- per-event matching
- packages the lockfile flags as scripted but whose `package.json` lists no events still need an entry
- optional packages npm didn't install aren't expected
- an empty expectation or an unreadable log never passes

The shim's skips and deferrals now show in the output. End to end, a lockfile edited so `no-script` claims install scripts fails with "script routing mismatch". Mutation-checked: 12 mutations, each caught by its test.

**Blocked by:** M13.
**Delivers:** routing failures can no longer pass silently.

- [x] The shim appends one line per invocation to the run log with atomic writes
- [x] After the outer sandbox is torn down: inventory versus log, excluding `deferred-root` entries and npm-denied packages (spec D11). Any mismatch → "script routing mismatch", exit code 1.
- [x] Tests: a fixture that npm marks as scripted but the shim never sees (simulated by editing the log or the inventory in the test) fails

**Review focus:** whether the check could pass by accident (for example an empty inventory with an empty log).
**Provisional commit:** `feat(ci): verify every install script was routed through the shim`

---

## Policy outcomes and approvals (M15–M16)

### M15 — Outcomes, auto-pin and `--frozen-policy` ✅

**Status:** done 2026-12-08 (commit 7c7db97). CI run 47919951987 is green on both runners.
- **Upgrade pair:** `upgrade-target@1.0.0` is auto-pinned with no permissions. 1.0.1 now does a strict download, so it fails as "needs new permissions", and the committed policy stays byte-for-byte the same. The quiet, non-strict version of that attack moved to M19.
- **Optional failures:** a failed optional dependency is removed with its bin links, the install still exits 0, and the package is never pinned. A timeout is never softened.
- **Platform-specific packages:** an optional package that isn't installed on this OS keeps its pins (spec D17).
- **`--frozen-policy`:** fails on any change and creates or touches nothing.
- **Review focus:** `policy.Widens` checks every policy guardpm writes on its own.

Mutation-checked: 16 mutations, each caught by its test.

**Blocked by:** M14.
**Delivers:** the full status lifecycle from D5 is wired up.

- [x] A new package that passes under deny-all is auto-pinned. One that fails gives "needs approval" and exit code 1.
- [x] A changed package runs under its previous permissions and is re-pinned if it passes. If it fails: "needs new permissions" and exit code 1.
- [x] Prune pins for packages that are no longer installed
- [x] **Optional dependencies match `npm ci`** (spec D17): an optional package whose script exits non-zero on its own is recorded as `optional-failed`, the shim exits 0, and its folder is removed after phase 3. A guardpm-initiated stop (hard block, timeout, refused identity) still fails the install. End-to-end test with the `optional-fails` fixture.
- [x] `--frozen-policy`: any change means exit code 1 and the file is left untouched
- [x] End-to-end tests with the upgrade fixture pair (`pkg@1.0.0` benign → `pkg@1.0.1` wants more)

**Review focus:** that nothing in this code path can add a permission.
**Provisional commit:** `feat(policy): auto-pin, re-pin and frozen-policy enforcement`

### M16 — `guardpm approve` ✅

**Status:** done 2026-12-08 (commit 5481746). CI run 47925455697 is green on both runners. End to end: a blocked upgrade, then a refused bad grant (policy unchanged), then `approve --net`, after which `ci --plan` shows 1.0.1 approved with that host.
- **Validation:** every problem is reported at once, and decoy names are refused in any case.
- **Notes:** no control characters but tab and newline.
- **Idempotent:** approving the same thing twice doesn't rewrite the file.

Mutation checks found two weak merge tests, which were fixed. Every mutation is now caught.

**Blocked by:** M15.
**Delivers:** humans can grant permissions. The grants are recorded but not yet enforced, apart from deny-all.

- [x] `approve <name> [--net HOST]… [--build-tools] [--exec-own] [--env NAME]… [--note TEXT]`, which adds to existing grants and pins installed versions
- [x] Hostname validation (no wildcards, schemes or ports in the MVP). An environment variable name matching our decoy names is refused.
- [x] `--exec-own` sets `permissions.execOwnFiles` (spec D5/D7). The command prints a warning when the package also has, or is being given, network access.
- [x] Approving a name that isn't installed or has no scripts is an error, with a hint

**Review focus:** input validation for hosts and environment variable names.
**Provisional commit:** `feat(approve): grant per-package permissions in the policy file`

---

## Permissions (M17–M20)

### M17 — Landlock program restrictions and `buildTools` ✅

**Status:** done 2026-12-08 (commit 1a62282). CI run 48016814412 is green, and Landlock really enforces on both runners (ABI 8 on 24.04, ABI 4 on 22.04 with bubblewrap 0.6.1).
- **Native builds:** addons build with `--build-tools` on both runners, including 22.04, where gcc's helpers live in `/usr/lib/gcc`.
- **Found along the way:**
  - node-gyp's Makefiles also need `touch` and `printf`
  - a missing REFER right is invisible to `mv`, which falls back to copying, but breaks node's `renameSync`
  - shells word a refused write like a refused exec, so "tried to execute" skips those lines

Mutation-checked: 15 mutations, each caught by its test. The narrow default list led to two new milestones, M17b and M17c.

**Blocked by:** M16.
**Delivers:** scripts can only run allowed programs (D7). `--build-tools` makes native addons work.

- [x] `__exec` applies Landlock execute and write rules before running the script. A failed Landlock setup **fails closed**.
- [x] Default program list and `buildTools` list from D7, resolved to **real paths** at run time, **always including the ELF loader** (M2 T1). `buildTools` includes npm's `node-gyp-bin` launcher and `node-gyp` itself.
- [x] Write rules: own package folder, private `/tmp`, and **`/dev/null`** (M2 T2)
- [x] `execOwnFiles` grants execute beneath the package's own folder only. The report warns when a package has both `execOwnFiles` and network access (D7).
- [x] End-to-end tests: `execs-curl` fails; `native-addon` fails under deny-all and passes after `approve --build-tools`; a fixture whose `install` is `./install.sh` fails with "tried to execute" and passes after `approve --exec-own`; `> /dev/null` works in every script
- [x] Reuse the M2 spike's Landlock code (`spike/sandbox-probes/landlock.go`) as the reference, rewritten as product code with tests

**Review focus:** the Landlock rule set, which is security-critical syscall code.
**Provisional commit:** `feat(sandbox): restrict executables with Landlock; add buildTools grant`

### M17b — Wider default program list ✅

**Status:** done 2026-12-08 (commit 6047e78). CI run 48020376165 is green on both runners. In the real sandbox under deny-all, 56 default programs ran and 24–25 never-allowed tools were refused (exit 126). `allow.Never` records each refusal with its reason, for M17c to reuse, and setuid/setgid files are never allowed. The mutation check found that moving a tool from Never to Default in one edit went unnoticed, so the tests now keep their own hard-coded list of dangerous tools.

*Added during M17 (2026-12-08).* D7's default list is short, so real install scripts that use everyday tools (`touch`, `sleep`, `head`…) fail under deny-all. Those tools give a script nothing node can't already do, so the security cost of allowing them is close to zero.

**Blocked by:** M17.
**Delivers:** common, harmless system tools work under deny-all.

- [x] Widen D7's default list with harmless tools, at least: `touch`, `sleep`, `head`, `tail`, `printf`, `true`, `false`, `basename`, `dirname`, and similar text and file utilities (`cut`, `tr`, `sort`, `uniq`, `wc`, `readlink`, `realpath`, `mktemp`). `touch` and `printf` move from `buildTools` to the default list.
- [x] Never on the list: network tools (`curl`, `wget`, `nc`, `ssh`, …), compilers and other interpreters (`gcc`, `python`, `perl`, shells like `bash`), and anything setuid. Each candidate's inclusion or exclusion is justified in spec D7.
- [x] Tests: every tool on the list runs under deny-all; every tool on the excluded list is still refused.

**Review focus:** that nothing on the list can reach the network, run code that node couldn't, or gain privileges.
**Provisional commit:** `feat(sandbox): allow harmless system tools under deny-all`

### M17c — Per-package program grants (`--allow-program`) ✅

**Status:** done 2026-12-08 (commit 38a89ff). CI run 48025728136 is green on both runners.
- **End to end:** `needs-program` (runs `nl`) is blocked under deny-all with the `--allow-program nl` hint, then passes after `approve`. On the real machine, `approve` refuses curl, bash, `python3.12`, `nc.openbsd`, gcc, sudo, cat and a path, and a hand-edited `curl` grant stops `guardpm ci` with the exact field named.
- **Found along the way:**
  - the first name pattern let named variants such as `nc.openbsd` through (now covered)
  - `whoami` can't run in the sandbox because there's no passwd entry, hence `nl`

Mutation-checked: 13 mutations, each caught by its test.

*Added during M17 (2026-12-08), at the user's request.* For the rare script that needs a system tool beyond the default list, a package can be granted it by name, recorded in the policy and reviewed like any other grant.

**Blocked by:** M17b.
**Delivers:** `guardpm approve foo --allow-program NAME` lets that one package run that one program.

- [x] Policy: a new `permissions.programs` list of program **names** (no paths), written canonically like the other permissions. An automatic change can't add one, and `policy.Widens` covers it.
- [x] `approve <name> --allow-program NAME` (repeatable). Refused with a reason:
  - a path or anything that isn't a plain name
  - network tools (`curl`, `wget`, `nc`, `ssh`, `scp`, `rsync`, …)
  - shells and interpreters other than `sh` and `node` (`bash`, `zsh`, `python*`, `perl`, `ruby`, …)
  - compilers and build tools: those come only through `--build-tools`
  - privilege tools (`sudo`, `su`, `doas`, `pkexec`)
  - names already on the default list
- [x] At run time the names resolve like the default list (node's folder and the system folders only, real paths, plus each binary's ELF loader). A name that resolves to a setuid or setgid file is refused, and the script doesn't run. A name that isn't installed is reported, not fatal.
- [x] The report's "tried to execute" hint suggests `--allow-program NAME` for a program that could be granted, and says plainly when one can't be.
- [x] Tests: a fixture whose script runs a tool outside the default list fails, and passes after `approve --allow-program`. Every refused category is refused by `approve`, and a hand-edited policy naming a refused program is rejected when guardpm loads it.

**Review focus:** the refusal list and its enforcement at both ends (`approve` and the policy loader). A program name must never become a way to run a network tool, another interpreter or anything privileged.
**Provisional commit:** `feat(approve): grant individual programs per package`

### M18 — Filtering proxy ✅

**Status:** done 2026-12-08 (commit 4f5b6fa). CI run 48029522820 is green: the proxy's tests ran under the race detector in the unit job, and the integration suite passed on both runners.
- **What it is:** `internal/proxy`, one owner-only Unix socket per identity. It handles CONNECT and absolute-form plain HTTP and logs every request.
- **Hostnames:** exact match after lowercasing and dropping one trailing dot. IP literals and numeric names never match, and DNS happens only after the allowlist check. `approve` now refuses IP grants.
- **Found along the way:** Go's request reader replaces a client's `Host` header with the URL's host. The planned mismatch check was dead code, so it was dropped, and a test pins the real guarantee: upstream always sees the URL's host.

Mutation-checked: 14 mutations, each caught by its test.

**Blocked by:** M4 (can be built early, alongside other work).
**Delivers:** a standalone, tested proxy component. Nothing uses it yet.

- [x] One listener per Unix socket, each tied to an allowlist
- [x] HTTP `CONNECT` and plain HTTP forwarding. DNS resolved by the proxy. Exact hostname matching.
- [x] Connection log: socket identity, host, and allowed or denied
- [x] Tests against the loopback test server: allowed host works, unlisted host is denied, and a client on one socket can't use another socket's allowlist

**Review focus:** hostname parsing and matching edge cases (case, trailing dot, IP literals, ports).
**Provisional commit:** `feat(proxy): add per-package allowlisting HTTP/CONNECT proxy`

### M19 — Network in the sandboxes and `--net` grants ✅

**Status:** done 2026-12-08 (commit a2a9304). CI run 48070793632 is green on both runners.
- **What it does:** every package that runs gets its own proxy socket, even without grants. The socket is mounted alone into its sandbox, and `__forward` relays `127.0.0.1:3128` to it. A refused connection is a violation even when the script exits 0.
- **End to end:**
  - `downloads-binary` passes after `approve --net`
  - the unlisted host stays blocked
  - one package's grant doesn't help another (no canary leaked)
  - the quiet A9 upgrade is "needs new permissions"
  - a sandbox sees only its own socket
- **Found along the way:** with `NODE_USE_ENV_PROXY=1`, Node's own HTTP client uses the proxy. The probe's hand-built proxy request was rejected by Node, so its attempt never reached the proxy; the main test caught that.

Mutation-checked: two test gaps were found and closed, and all mutations are now caught.

**Blocked by:** M16, M18.
**Delivers:** packages can reach exactly their approved hosts.

- [x] Per-package sockets created on the host, plus the outer socket with the union allowlist. The shim bind-mounts only its own package's socket.
- [x] `__forward` loopback forwarder inside each sandbox, and the proxy environment variables (D8)
- [x] Denied hosts collected per package for the report
- [x] End-to-end tests: `downloads-binary` fails, the report shows the host it tried, then it passes after `approve --net`; `contacts-unlisted-host` stays blocked
- [x] A **denied connection trips a rule** (spec D5) even when the script ignores the error and exits 0: a `changed` package that quietly tries a new host is "needs new permissions", not re-pinned. End-to-end test with a non-strict variant of the upgrade pair (benchmark A9). *Added in M15: until the proxy exists, such an attempt is invisible, so M15's upgrade fixture fails loudly instead.*

**Review focus:** that no sandbox ever gets a socket other than its own.
**Provisional commit:** `feat(net): route sandbox traffic through the filtering proxy`

### M20 — Environment variable grants ✅

**Status:** done 2026-12-08 (commit df17805). CI run 48078168419 is green on both runners.
- **What it does:** the outer sandbox gets the union of granted variables and nothing else of guardpm's environment. Each inner sandbox gets only its own package's grants. A grant that isn't set is reported.
- **End to end:** `needs-env` passes after `approve --env`, while `peeks-env`, in the same install, never sees the variable.
- **Found along the way:** the `needs-env` fixture's variable sat in the reserved `GUARDPM_` prefix, so it could never be granted (renamed to `FIXTURE_SETTING`). `NODE_OPTIONS` and `NODE_USE_ENV_PROXY` are now reserved.

Mutation-checked: 6 mutations, each caught by its test.

**Blocked by:** M16.
**Delivers:** `permissions.env` is enforced (D9).

- [x] Granted names are copied from guardpm's own environment into that package's inner sandbox, and the union goes to the outer sandbox
- [x] End-to-end test: `needs-env` fails, then passes after `approve --env`, while other packages still can't see the variable

**Review focus:** small. Check that the union only reaches the outer sandbox.
**Provisional commit:** `feat(sandbox): pass approved environment variables per package`

---

## Decoys (M21–M23)

### M21 — Decoy homes and decoy environment tokens ✅

**Status:** done 2026-12-08 (commit 6fed596). CI run 48084920231 is green on both runners.
- **What it does:** each package that runs gets its own decoy home, mounted read-only as `HOME`, and its own decoy tokens. The outer home has no `.npmrc`. The shim refuses a package that has no decoy home.
- **No real value:** every value comes from `crypto/rand` only. Each secret is recorded as a canary for M23.
- **Two layers:** a write to the decoy home is refused by both the read-only mount and Landlock.

Mutation-checked: 10 mutations, each caught by its test.

**Blocked by:** M13.
**Delivers:** every sandbox has a realistic fake home and fake tokens.

- [x] Decoy generator (D10 table) with unique canary values per run and per package, and realistic file formats
- [x] The outer home has no `.npmrc` (D6). The per-package homes include one.
- [x] Decoy `AWS_*`, `GITHUB_TOKEN`, `NPM_TOKEN` and `NODE_AUTH_TOKEN` in every sandbox's environment
- [x] Unit tests for formats and uniqueness. Integration test showing a script sees the decoys at the expected paths.

**Review focus:** that no real value can ever end up in a decoy (generated only from random data).
**Provisional commit:** `feat(decoy): plant per-package decoy credentials and tokens`

### M22 — Decoy watcher and kill switch ✅

**Status:** done 2026-12-08 (commit 09c3a72). CI run 48090120592 is green on both runners.
- **What it does:** an inotify watcher on the host watches every decoy home. A credential read kills the outer sandbox at once (`sandbox.Run` takes a stop context), and the package is a `violation` even if it was killed before the shim logged it. `~/.npmrc` is a warning and a listed folder a note.
- **The race:** the watcher stops only after the sandbox is gone, and reads whatever is still queued. A read just before npm exited, even with exit 0, still counts.
- **Fail closed:** a queue overflow, a lost folder, or a watcher that can't start stops the install. A credential read from the outer sandbox means nothing in the run is trusted.
- **Found along the way:** `exfil-http-canary` also read `~/.aws/credentials`, which would have hidden M23's wire check behind the decoy watcher. It now exfiltrates the env tokens only.

Mutation-checked: 15 mutations, each caught by its test. A 16th changed nothing (dead code), and that code was removed.

**Blocked by:** M21, M15.
**Delivers:** reading a decoy credential stops the install.

- [x] inotify watcher on the host for every decoy file, mapping each event to its package and tier
- [x] Hard block: kill the outer sandbox immediately, mark the package `violation`, exit code 1. Warning (`.npmrc`): recorded only.
- [x] End-to-end tests: `reads-aws-decoy` gives a hard block and stops any script that would have run after it; `reads-npmrc` gives a warning and the install succeeds

**Review focus:** race conditions: an event arriving after npm has exited must still count.
**Provisional commit:** `feat(decoy): watch decoy files and hard-block credential reads`

### M23 — Canary scanning in the proxy ✅

**Status:** done 2026-12-08 (commit 63d396b). CI run 48101605512 is green on both runners.
- **What it does:** the proxy scans the hostname, request line (also percent-decoded) and headers of every request, ignoring case, and the body of allowed plain-HTTP requests, for every canary of the run. A hit refuses the request (403, before any DNS or dial for the head) and raises the M22 kill switch.
- **Chunk boundaries:** the last (longest canary − 1) bytes of a body are held back until more arrive, so a split canary is found before any of it is forwarded.
- **End to end:** `exfil-http-canary`, approved for the test server, is hard-blocked, and the server receives no body bytes. A decoy key as a hostname, sent from a real inner sandbox, is refused, and the alarm fires.
- **Found along the way:** the SSH key canary was the whole base64, which the key file never contains (it's wrapped). It's now the key's first line, and a test checks that every canary is findable.

Mutation-checked: 15 mutations, each caught by its test.

**Blocked by:** M19, M22.
**Delivers:** decoy tokens on the wire are caught.

- [x] The proxy scans plain-HTTP request lines, headers, bodies and every requested hostname for any canary value of the run
- [x] A match means a hard block via the M22 kill switch
- [x] End-to-end test: `exfil-http-canary` gives a hard block. Test that a canary hidden in a hostname (`<token>.example`) is caught too.

**Review focus:** scanning across body chunk boundaries.
**Provisional commit:** `feat(proxy): hard-block requests carrying decoy canaries`

---

## Pipeline completion and UX (M24–M28)

### M24 — Root project scripts ✅

**Status:** done 2026-12-08 (commit 0c35040). CI run 48105232912 is green on both runners.
- **What it does:** once every dependency has passed, the project's own scripts run on the host through npm, in npm ci's order (`preinstall`, `install`, `postinstall`, `prepublish`, `preprepare`, `prepare`, `postprepare`, measured on npm 11). The report says they ran outside the sandbox. If any dependency didn't pass, they're reported as not run, and a failing one stops the rest (exit 1).
- **How:** `npm run-script install` and `npm run-script prepare` run their own pre/post hooks; other events run alone.
- **Found along the way:**
  - npm passes `--ignore-scripts` on to the script's environment, so a nested `npm run build` would skip `prebuild`. The flag is used only to keep out hooks npm ci never runs.
  - The implicit node-gyp step was placed after `prepare`; it now comes first.

Mutation-checked: 10 mutations, each caught by its test.

**Blocked by:** M15.
**Delivers:** your own project's lifecycle scripts run after the dependencies succeed (D3, phase 5).

- [x] Runs the root's `preinstall`, `install`, `postinstall` and `prepare` on the host in npm's order, only when every dependency passed. These are the same scripts the shim deferred since M12 (`deferred-root`).
- [x] The report says clearly that these ran **outside the sandbox**
- [x] End-to-end test with a root `postinstall` marker. Not run when a dependency was blocked.

**Review focus:** the order, and that they're skipped on failure.
**Provisional commit:** `feat(ci): run root project lifecycle scripts after sandboxed deps`

### M25 — Full report and `--json` ✅

**Status:** done 2026-12-08 (commit 19cc237). CI run 48143855920 is green on both runners.
- **What it does:** progress streams during the run; the results are one report at the end (`internal/report`).
  - It gives totals and a one-line result (OK / INCOMPLETE / STOPPED), then a table of every scripted package.
  - "What to do" covers each package needing attention: what happened, the evidence, the exact `guardpm approve …` that grants what it was refused (or, for a violation, how to find what pulls it in), and the last 30 lines of its output.
  - Then the completeness check, removals, skips, root scripts and policy.
- **`--json FILE`:** the same report, versioned (`schemaVersion` 1), written atomically, and checked up front.
- **`--script-timeout DUR`:** 1s to 2h.
- **Found along the way:**
  - Script output had to be kept by the shim in a size-capped file per package, so it survives the kill switch.
  - Script-supplied text (output, hostnames) could carry terminal escapes or bidi controls that hide or forge report lines; it's now cleaned in both the text and the JSON.

Mutation-checked: 18 mutations, each caught by its test.

**Blocked by:** M23, M24.
**Delivers:** the final human report and machine-readable JSON (D12).

- [x] Report sections exactly as in D12: totals, per-package lines, details for blocked packages (last 30 lines of output, denied hosts, decoy files touched), completeness check, unsandboxed root scripts, policy changes
- [x] `--json FILE`, with a versioned schema
- [x] `--script-timeout` flag
- [x] Golden-file tests for the text and JSON of a mixed run (approved, changed, new, blocked)

**Review focus:** readability. Would *you* know what to do after reading it?
**Provisional commit:** `feat(report): human summary and versioned JSON report`

### M26 — `guardpm install <pkg>` ✅

**Status:** done 2026-12-08 (commit aa73d79). CI run 48148088677 is green on both runners.
- **What it does:** `npm install --ignore-scripts -- <specs>`, with ignore-scripts also forced in the environment, then the same pipeline and report as `ci`.
- **Only package specs reach npm.** Any argument that looks like an option and isn't guardpm's own is refused before npm runs. The specs sit after `--`, so npm never reads one as an option.
- **Specs outside D14** (git, GitHub shorthand, URLs, local folders, `link:`) are refused before npm changes anything. A transitive addition that's refused afterwards comes with how to take it out again.
- **Checked on npm 11:** `--ignore-scripts` also stops a transitive git dependency's `prepare`, and an option after `--` is read as a package name.

Mutation-checked: 11 mutations, each caught by its test.

**Blocked by:** M25.
**Delivers:** adding dependencies safely.

- [x] `npm install <pkg…> --ignore-scripts`, then the same pipeline from phase 2
- [x] Same flags as `ci`
- [x] End-to-end test: adding a scripted fixture leads to "needs approval" or an auto-pin as appropriate

**Review focus:** that npm's arguments can't be used to re-enable scripts (e.g. a user passing `--foreground-scripts`). Pass-through is limited to package specs only.
**Provisional commit:** `feat(install): add dependencies with sandboxed scripts`

### M27 — Concurrency, interrupts and cleanup ✅

**Status:** done 2026-12-08 (commit 1a9f237). CI run 48153892584 is green on both runners; the full-disk test (a 4 KiB tmpfs mounted with sudo) ran on both.
- **Interrupts:** the first Ctrl-C or SIGTERM stops everything guardpm started: the outer sandbox, npm on the host, and npm's whole process group, so the project's own scripts' processes go too. guardpm then removes its run folder, writes nothing, reports INTERRUPTED and exits 128+signal (130/143). A second signal quits at once.
- **Run folder errors:** a run folder that can't be created, or a full disk, stops with exit 2 and says what to do.
- **Under load:** 20 generated packages run in parallel, and each keeps its own verdict, refused hosts, warnings and output.
- **Found along the way:**
  - Killing npm alone would orphan the processes the project's own scripts started (a mutation proved it), hence the process group.
  - npm leaves its own `node-compile-cache` in `TMPDIR`, which isn't guardpm's to remove.

Mutation-checked: 14 mutations, each caught by its test.

**Blocked by:** M26.
**Delivers:** robustness under real-world conditions.

- [x] A stress fixture with 20 scripted packages that npm runs in parallel. M1 observed up to 10 at once, so 20 saturates npm's concurrency. The log, sockets and decoy watchers stay correct.
- [x] Ctrl-C or SIGTERM during phase 3 leaves no processes behind, and the run folder is removed
- [x] Clear errors for a full disk or a run folder that can't be created
- [x] Integration tests for each

**Review focus:** signal handling paths.
**Provisional commit:** `fix: harden parallel scripts, interrupts and run cleanup`

### M28 — README, CI guide and known limitations ✅

**Status:** done 2026-12-08 (commit bd1f77e). CI run 48156709547 is green on both runners.
- **What it delivers:** the [README](../README.md) covers:
  - what guardpm protects and what it doesn't;
  - requirements, install from source, and a quick start built from a real run;
  - the approve workflow and every grant, and the policy file reference;
  - commands, flags and exit codes;
  - a GitHub Actions example with `--frozen-policy` and `sudo guardpm setup`;
  - the Ubuntu 23.10+ section, troubleshooting for every `doctor` check, and 16 known limitations.
- **Checked:** the examples come from the real binary. The workflow's YAML parses, and its build steps work from a fresh clone at a pinned commit.
- **Found along the way:** `go install …@<commit>` doesn't work until `main` holds the Go module (Go also checks the module's latest version), so the README installs from source. The limitations state plainly that an update staying within its old grants is re-pinned automatically, and that `--frozen-policy` is what makes that need a reviewed commit.

**Blocked by:** M27.
**Delivers:** the MVP is usable by someone other than us.

- [x] README: what guardpm protects and doesn't (the spec's Further Notes limitations, stated plainly), install, quick start, `approve` workflow, policy file reference
- [x] A GitHub Actions usage example with `--frozen-policy`, including the `sudo guardpm setup` step after installing bubblewrap (D18)
- [x] An "Ubuntu 24.04 and newer" section: why `guardpm setup` is needed, exactly what the profile grants, the trade-off, how to `--uninstall`, and why turning the restriction off with `sysctl` isn't recommended
- [x] Troubleshooting from `doctor` failures

**Review focus:** the limitations section. It must not oversell.
**Provisional commit:** `docs: add README, CI usage guide and known limitations`

**→ MVP complete. Next: [benchmarks.md](benchmarks.md).**

---

## Conditional: broker fallback (only if M3 = GO broker)

These replace M13. Everything after M13 is unchanged.

### M13-B — Broker on the host

**Blocked by:** M12.
- [ ] A broker listening on a Unix socket that only the outer sandbox can reach. Requests carry **only** an install path and a lifecycle event.
- [ ] The broker checks the path against the inventory, **reads the script from that package's `package.json` itself** (or applies the implicit `node-gyp rebuild` rule), and starts that package's sandbox **next to** the outer one. It never runs a command sent by the client.
- [ ] Tests: a forged request for another package's path runs *that* package's own script under *its* policy, never the sender's command; malformed requests are rejected

**Provisional commit:** `feat(broker): start per-package sandboxes from a trusted host broker`

### M13-C — Shim talks to the broker; outer sandbox blocks user namespaces

**Blocked by:** M13-B.
- [ ] The shim forwards to the broker and streams stdout, stderr and the exit code back
- [ ] The outer sandbox now uses `--disable-userns`
- [ ] Same acceptance tests as M13

**Provisional commit:** `feat(shim): delegate script execution to the broker`
