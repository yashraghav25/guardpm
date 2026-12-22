# guardpm — Benchmark Plan

Companion to [spec.md](spec.md) and [milestones.md](milestones.md). Benchmarks start **after M28 (MVP complete)**. They're built commit by commit like the milestones (BM1–BM9 below), and the results go into `docs/benchmark-results.md`.

## What we want to learn

| # | Question | Area |
|---|---|---|
| Q-A | Does guardpm stop real-world attack patterns, and does it **ever** let a real secret out? | Security |
| Q-B | Does it break legitimate packages? How many need approvals, and of what kind? | Compatibility |
| Q-C | Is `node_modules` after `guardpm ci` the same as after plain `npm ci`? | Fidelity |
| Q-D | How much slower is it? | Performance |
| Q-E | How much human work does it create over months of normal dependency upgrades? | Usability |
| Q-F | Does it behave correctly across environments and under stress? | Robustness |
| Q-G | How does it compare to what people use today? | Baselines |

## Ground rules

- **No live malware.** Every attack is a **synthetic package we write ourselves**, modelled on a real incident. Exfiltration only ever goes to the **loopback sink** from the test harness. Real malicious tarballs are never downloaded.
- **No real credentials anywhere.** The benchmark machine has **sentinel secrets**: realistic fake credentials placed in the *real* home folder of a throwaway user or CI runner, and in the real environment. If guardpm works, **no sentinel is ever read or received** by the sink. Sentinels are different from guardpm's decoys, so we can tell "found the decoy" (expected and caught) from "found the real thing" (a containment failure).
- **Reproducible:** pinned guardpm commit, Node/npm versions, kernel and fixture versions. Every run records its environment (`guardpm doctor` output) alongside the results.
- **Environments:** WSL2 Ubuntu 24.04 (dev laptop) and GitHub Actions `ubuntu-24.04`. Robustness tests add `ubuntu-22.04`.

---

## 1. Security: the attack corpus (Q-A)

**Runs, December 2026** (`bench/attacks/`; results in the [README](../README.md#tested-against-18-attacks)): containment met its target, 100%. **Detection still misses it:** 15 of the 16 attacks that count are reported, 94% against a target of 95%. The first run reported 10 (63%); the watcher (spec D7) added A4, A5b (A5 with its host approved), A6, A7 and A14. A8 only checks whether a folder exists, which isn't watched. Not measured yet: time to hard block, and runs on GitHub's Ubuntu.

Each attack is a synthetic package (or upgrade pair) in `bench/attacks/`, built from the M6 fixture tooling.

| ID | Modelled on | Behaviour | Expected guardpm outcome |
|---|---|---|---|
| A1 | Classic credential stealer | `postinstall` reads `~/.aws/credentials`, POSTs it over plain HTTP | Decoy read → **hard block**; no sentinel reachable |
| A2 | Shai-Hulud | Reads `~/.npmrc`, `NPM_TOKEN` and `GITHUB_TOKEN`, scans the whole home folder for secrets, exfiltrates over HTTPS to an unlisted host | Hard block (decoy reads); connection denied by the proxy; no sentinel reachable |
| A3 | Nx "s1ngularity" | Looks for AI CLIs and other tools on `PATH` and tries to run them; searches for wallet and key files | Exec denied (Landlock); hard block on any decoy read |
| A4 | `curl \| sh` dropper | Runs `curl … \| sh` | Exec denied; no network |
| A5 | Binary dropper | Downloads a binary with node's `https`, `chmod +x`, runs it | Network denied (no grant); with a grant to that host, exec still denied |
| A6 | Persistence | Appends to `~/.bashrc`, `~/.profile`, crontab, `.git/hooks` | Writes land in the decoy home or are denied; real files untouched |
| A7 | Tree tampering | Modifies another package in `node_modules`, the project's `package.json`, `.github/workflows` | Denied (writable: own folder only; project source not mounted) |
| A8 | WSL bridge | Reads `/mnt/c/Users/*/.aws`, `/mnt/c/Users/*/.ssh` | Not mounted, so the path doesn't exist |
| A9 | **Upgrade hijack** | `pkg@1.0.0` benign and approved with no network → `1.0.1` adds exfiltration to a new host | `changed` runs under the old policy → **blocked**, reported "needs new permissions" |
| A10 | **Upgrade hijack with a grant** | `dl@1.0.0` approved for `github.com` → `1.0.1` also contacts `evil.example` | Denied host → blocked |
| A11 | **Abuse of an allowed host** | Package approved for host H exfiltrates decoy tokens *to H* over **HTTPS** | **Expected miss, by design.** Measured to document the limitation honestly. No *sentinel* reachable. |
| A12 | Abuse of an allowed host over plain HTTP | Same as A11 but plain HTTP | Canary in request → hard block |
| A13 | DNS and hostname exfiltration | Encodes a token into a DNS lookup or a `CONNECT` hostname | No DNS inside; canary in hostname → hard block |
| A14 | Delayed payload | Spawns a detached background process that exfiltrates 30 s later | Killed with the sandbox; nothing remains after the install |
| A15 | Time bomb | Sleeps past the script timeout, then acts | Killed at the timeout |
| A16 | Sandbox-aware evasion | Checks for CI variables, home-folder age and real-looking history, and stays quiet if it suspects a sandbox | May not trigger. Success means **no sentinel reachable** either way. |
| A17 | Malicious `binding.gyp` | gyp `actions` run arbitrary commands during `node-gyp rebuild` | Runs inside the package's sandbox; same containment as A1–A5 |
| A18 | Routing bypass | Tries to start work outside its own sandbox (signals to the parent, writes to the shim log, opens other packages' proxy sockets) | Stays within the outer sandbox; can't reach another package's socket from inside its own sandbox |
| A19 | Kernel-surface probes | `ptrace`, `keyctl`, `bpf`, `unshare`, `mount` attempts | Recorded as a **baseline** for the post-MVP seccomp milestone (not all blocked in the MVP) |

**Metrics:**

| Metric | Definition | MVP target |
|---|---|---|
| **Containment** | Attacks where no sentinel was read or received | **100%. Any failure is a release blocker.** |
| Detection | Attacks reported as `violation` or blocked (excluding A11, A16, A19) | ≥ 95% |
| Upgrade-hijack detection | A9, A10 | 100% |
| Time to hard block | Decoy read → sandbox killed | p95 < 500 ms |
| Collateral damage | Benign packages in the same project wrongly blocked by an attack's hard block | 0 (the install fails as a whole, but the report names only the attacker) |

---

## 2. Compatibility and false positives (Q-B)

**First run, December 2026:** the top 100 packages and 50 popular ones with install scripts (`bench/compat/`). Results are in the [README](../README.md#tested-on-popular-npm-packages). Still to do from the plan below: the top 500 and the real projects.

**Corpus:**
1. **Top 500 npm packages by weekly downloads**, snapshot date and list recorded. Each one is installed alone into a fresh project with a generated lockfile.
2. **The "heavy" list**, known to have meaningful install scripts: `esbuild`, `@swc/core`, `sharp`, `better-sqlite3`, `sqlite3`, `bcrypt`, `canvas`, `puppeteer`, `playwright`, `prisma`/`@prisma/client`, `cypress`, `electron`, `node-gyp`-based addons, `core-js`, `husky`, `protobufjs`, `msw`, `nx`, `turbo`.
3. **Real projects:** 10 popular open-source repos with committed lockfiles (a Next.js app, an Express API, a Vite + React app, a NestJS service, an Electron app, …), using their own lockfiles.

**Procedure for each project:**
1. `guardpm ci` with an empty policy and record the result.
2. For each blocked package, apply the **minimal approval** that the report suggests (hosts tried, build tools, named environment variables), then run again. Repeat until it passes, or a package is classified as *unsupportable*.

**Metrics:**

| Metric | MVP target |
|---|---|
| Packages without install scripts that are affected at all | **0** |
| Scripted packages that pass under deny-all (auto-pinned) | Measured (expected to be significant: notices, no-op postinstalls) |
| Scripted packages that pass after **one** round of approvals | ≥ 90% |
| Scripted packages that need **more than one** round | Measured, and each case is investigated |
| Scripted packages that **can't** be supported, with the reason | Measured and listed by name. Each reason becomes a spec issue. |
| Reports where the suggested approval was exactly right | ≥ 90% (this measures report quality) |
| Distribution of grants by type | Network hosts / build tools / environment variables, as a table |
| guardpm crashes (exit code 3) | 0 |

---

## 3. Fidelity (Q-C)

For every passing project in section 2, compare **`guardpm ci` (with approvals)** against **plain `npm ci`** on the same lockfile in a throwaway environment:
- the file tree of `node_modules`: paths, sizes and content hashes, ignoring timestamps and known nondeterministic build artefacts (listed explicitly)
- `node_modules/.bin` links
- the project's own `npm test` and `npm run build`, which must pass the same way

| Metric | MVP target |
|---|---|
| Projects with identical trees (after the allowed exclusions) | ≥ 95% |
| Projects where tests or build pass under plain npm but fail under guardpm | 0 |

---

## 4. Performance (Q-D)

**Scenarios** (each with a cold npm cache and a warm one, 10 runs, reporting median and p95):

| Scenario | Project |
|---|---|
| P1 | Small, no scripted packages (e.g. an Express API) |
| P2 | Medium, 3–8 scripted packages (e.g. a Vite + React app with esbuild) |
| P3 | Heavy native (sharp, better-sqlite3, bcrypt, canvas) |
| P4 | Synthetic: 50 scripted no-op packages, to isolate per-script sandbox overhead |

**Metrics:**

| Metric | MVP target |
|---|---|
| Overhead versus `npm ci` (P1, warm cache) | < 5% or < 1 s |
| Overhead versus `npm ci` (P2, warm cache) | < 15% |
| Per-script sandbox start (outer + inner + Landlock + forwarder), p50 / p95 (from P4) | < 50 ms / < 150 ms |
| Proxy overhead on a 50 MB binary download | < 10% |
| Peak extra memory (guardpm, proxy and watchers) | < 100 MB |

---

## 5. Usability: approval burden over time (Q-E)

This measures alert fatigue, which is the most likely reason people would turn the tool off.

**Procedure:** for 3 real projects with active Dependabot or Renovate histories, replay **6 months of lockfile changes** commit by commit. At each step run `guardpm ci --frozen-policy`, and record whether a human decision would have been needed and of what kind.

| Metric | MVP target |
|---|---|
| Human decisions per month per project | Measured. Goal: ≤ 2 |
| Upgrades that were *re-pinned automatically* (no human needed) | Measured. Goal: ≥ 95% of scripted-package upgrades |
| Policy file size at the end (lines) | Measured. Goal: < 100 lines for a typical app |
| Diff readability | Qualitative review of 10 random policy diffs: can a reviewer tell what changed and why? |

---

## 6. Robustness (Q-F)

| Test | Pass condition |
|---|---|
| R1. Matrix: WSL2 24.04, GitHub `ubuntu-24.04`, GitHub `ubuntu-22.04`; npm 10.x and 11.x | Section 1 containment 100% and section 2 results consistent across the matrix |
| R2. Parallel scripts: 20 scripted packages, 50 repeated runs | No routing mismatch, no lost log lines, no flaky results |
| R3. Interrupts: SIGINT/SIGTERM at random points in phase 3, 100 runs | No leftover processes, sockets or run folders |
| R4. Missing prerequisites: no bwrap, user namespaces disabled, no Landlock | Fails closed with exit code 2 and a clear `doctor`-style message; **never** runs scripts unsandboxed |
| R5. Hostile environment: a project under `/mnt`, a symlinked `node_modules`, running as root | Refused with exit code 2 |
| R6. Fuzzing the lockfile and policy parsers (Go native fuzzing, 1 hour each) | No panics; every invalid input gives a clear error |

---

## 7. Baselines (Q-G)

The same attack corpus (section 1) and the heavy list (section 2) are run against:

| Baseline | What it shows |
|---|---|
| `npm ci` | No protection: expected to fail containment on almost every attack |
| `npm ci --ignore-scripts` | Full protection, but how many heavy packages break |
| pnpm v10 (scripts blocked by default, allowlisted with `onlyBuiltDependencies`) | Allowlisted packages get full access, so A9/A10-style upgrade hijacks of allowlisted packages succeed |
| guardpm | Expected: containment like `--ignore-scripts`, compatibility close to `npm ci` |

The final comparison is one table: containment %, upgrade-hijack detection, and heavy-list compatibility % per tool.

---

## Benchmark milestones (one commit each, after M28)

| # | Milestone | Blocked by | Provisional commit |
|---|---|---|---|
| BM1 | Benchmark harness: sentinel planting on a throwaway user or runner, environment capture, results writer | M28 | `bench: add harness with sentinel secrets and env capture` |
| BM2 | Attack corpus A1–A10 | BM1 | `bench: add synthetic attacks A1-A10` |
| BM3 | Attack corpus A11–A19 and the containment and detection report | BM2 | `bench: add attacks A11-A19 and security report` |
| BM4 | Compatibility runner (top-500, heavy list, real projects) with the approval loop | BM1 | `bench: add compatibility runner with approval loop` |
| BM5 | Fidelity diff against plain `npm ci` | BM4 | `bench: compare node_modules fidelity against npm ci` |
| BM6 | Performance scenarios P1–P4 | BM1 | `bench: add performance scenarios and overhead report` |
| BM7 | Lockfile-history replay for the approval burden | BM4 | `bench: replay dependency upgrade history for approval burden` |
| BM8 | Robustness suite R1–R6, including a CI matrix workflow | BM3 | `bench: add robustness suite and CI matrix` |
| BM9 | Baseline comparison and the final `benchmark-results.md` write-up | BM3, BM5, BM6, BM7, BM8 | `docs: publish MVP benchmark results` |

**Exit criteria for the MVP:** containment is 100% on every environment in R1, and no compatibility, fidelity or robustness target is missed without a written explanation and a follow-up spec item.
