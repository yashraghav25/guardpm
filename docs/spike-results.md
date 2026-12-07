# guardpm — Spike Results

Evidence for the assumptions in [spec.md](spec.md), gathered by milestones M1–M3
([milestones.md](milestones.md)). Each section links to the raw output it is based on.

| Milestone | Status |
|---|---|
| M1 — npm behaviour probes | ✅ Done (WSL), 2026-12-07 |
| M2 — sandbox primitives on WSL | ⏳ Not started |
| M3 — CI run and go/no-go | ⏳ Not started |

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
