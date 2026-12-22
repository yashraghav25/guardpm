# guardpm — MVP Specification

| | |
|---|---|
| **Status** | v1.0, ready to implement: design settled through three grilling rounds; spike complete with findings from M1 (S1–S8) and M2 (T1–T7) and the M3 verdict **GO nested** (U1/U2 → D18), see [spike-results.md](spike-results.md) |
| **Date** | 2026-12-07 |
| **Scope** | npm install-time scripts, on Linux only |
| **Companion docs** | [milestones.md](milestones.md) · [benchmarks.md](benchmarks.md) |

---

## Problem Statement

Running `npm install` or `npm ci` runs arbitrary code from every dependency in the tree, including indirect ones you never chose. A package's `preinstall`, `install` and `postinstall` scripts, and the `node-gyp rebuild` that npm runs implicitly for packages with a `binding.gyp`, run with **the developer's full privileges**:

- They can read `~/.aws/credentials`, `~/.ssh`, `~/.npmrc`, `~/.config/gh`, `.env` files, and on WSL the whole Windows drive under `/mnt/c`.
- They can read every environment variable. In CI that usually includes `NPM_TOKEN`, `GITHUB_TOKEN` and cloud credentials.
- They can open any network connection, run any binary, and write anywhere the user can.

Recent supply-chain attacks used exactly this. The Shai-Hulud worm and the Nx "s1ngularity" incident published a malicious patch version of a trusted package, and its install script harvested credentials and sent them out. It also used stolen npm tokens to republish itself.

The existing defences are all-or-nothing:

| Defence | Gap |
|---|---|
| `npm ci --ignore-scripts` | Breaks packages that need their scripts (esbuild, sharp, native addons) |
| pnpm v10 / Bun allowlists | An allowlisted package gets **full** access; a hijacked trusted package is not contained |
| npm 11 `allowScripts` (`npm approve-scripts`) | Same allow/deny model, built into npm. Advisory today, with blocking announced for a future release. An approved script still runs with full access. |
| Static scanners (Socket, GuardDog) | Advisory, and can be evaded |
| Version pinning | A compromised *new* version is installed the moment someone bumps the lockfile |

There is no tool that gives each package **only the permissions it needs to install**, records those permissions in the repo, and **blocks an upgrade that suddenly wants more**.

## Solution

`guardpm` is a command-line tool that wraps npm. It runs every dependency's install-time script inside a **Linux sandbox** with **default-deny, per-package permissions**. Permissions are recorded in a **policy file committed to the repo**, which works like a lockfile for behaviour.

From the user's perspective:

- `guardpm ci` replaces `npm ci`. npm still decides what gets installed, but no dependency's script can see your real home folder, your secrets, your environment variables or the network, unless that package has been granted exactly that.
- Most packages (95%+) have no install scripts and are unaffected.
- A package with scripts that works with no permissions is pinned automatically. Pinning never grants anything.
- A package whose script needs more (a download host, compilers, an environment variable) fails the install with a clear report. A human then grants exactly that with `guardpm approve`, and the grant shows up in the git diff for review.
- When a package is **upgraded**, the new version runs under the **old version's approved permissions**. If it now wants something new (for example to contact `pastebin.com` or read `~/.aws`), the install fails and says why. This is the core defence against hijacked-maintainer attacks.
- Fake credentials (decoys) are planted where real ones normally live. Any script that reads them is **blocked outright**, because no legitimate install script touches AWS keys or SSH keys.
- `guardpm ci --frozen-policy` fails CI if the policy would need any change, so CI can never silently accept new behaviour.

---

## User Stories

**Developer, everyday use**

1. As a developer, I want to run `guardpm ci` instead of `npm ci`, so that dependency install scripts can't steal my credentials.
2. As a developer, I want packages without install scripts to install exactly as they would with npm, so that adopting guardpm costs me nothing for most dependencies.
3. As a developer, I want guardpm to refuse a project with no lockfile, or with a lockfile older than version 2, and tell me how to fix it, so that the versions being sandboxed are pinned and known.
4. As a developer, I want `guardpm install <pkg>` to add a dependency the same way `npm install <pkg>` would, but with its scripts sandboxed, so that adding packages is as safe as installing them.
5. As a developer, I want a short, readable summary at the end of each run, so that I know what ran, under which permissions, and what was blocked.
6. As a developer, I want `guardpm doctor` to tell me whether my machine supports the sandbox, and how to fix it if not, so that I'm not left debugging kernel features.
7. As a developer on WSL, I want guardpm to guarantee that my Windows drive (`/mnt/c`) is never visible to any install script, so that my Windows credentials are safe too.
8. As a developer, I want my own project's `preinstall`/`postinstall`/`prepare` scripts to keep working unsandboxed after the dependencies finish, with that clearly stated in the report, so that tools like husky keep working.
9. As a developer, I want guardpm to fail clearly, rather than fall back to running scripts unsandboxed, whenever the sandbox can't be set up, so that a broken environment never silently removes my protection.

**Developer, granting permissions**

10. As a developer, I want a package whose script fails under deny-all to stop the install with the script's error output and the hosts it tried to reach, so that I can decide what to grant.
11. As a developer, I want `guardpm approve <pkg> --net <host>` to allow a package to reach specific hosts only, so that a binary downloader can fetch from its release host and nowhere else.
12. As a developer, I want `guardpm approve <pkg> --build-tools` to let a native addon use the compiler toolchain, so that packages like `better-sqlite3` can build.
13. As a developer, I want `guardpm approve <pkg> --env NAME` to pass one named environment variable through to a package, so that configuration such as `SHARP_IGNORE_GLOBAL_LIBVIPS` works without exposing every variable.14. As a developer, I want the policy file to list only packages that have install scripts, so that it stays short enough to review.
15. As a developer, I want the policy file to be sorted and stably formatted, so that each change appears as a minimal, readable git diff.
16. As a developer, I want automatic policy changes (pinning a version) to never grant a permission, so that only a deliberate `approve` widens what a package can do.

**Developer, upgrades**

17. As a developer, I want an upgraded package to run under the permissions approved for its previous version, so that a hijacked patch release can't quietly gain network or file access.
18. As a developer, I want the report to say clearly "this package's new version needs permissions the old one didn't", so that I can review the upgrade before trusting it.
19. As a developer, I want an upgrade that runs fine under the old permissions to be re-pinned automatically, with only the version and hash changing in the diff, so that routine upgrades don't need manual work.
20. As a developer, I want a package whose contents changed but whose version number didn't (a different `integrity` hash) to be treated like an upgrade, so that a re-published or tampered tarball is noticed.

**Security**

21. As a security-minded developer, I want every dependency script to run with a fake home folder containing decoy credentials, so that credential harvesting finds nothing real.
22. As a security-minded developer, I want any read of a decoy AWS, SSH, GitHub, gcloud, Docker or git credential to fail the whole install as a hard block, so that a credential-stealing package is stopped even though it got nothing real.
23. As a security-minded developer, I want a read of the decoy `~/.npmrc` to produce a warning rather than a block, so that legitimate tools that read npm's config don't cause false alarms.
24. As a security-minded developer, I want any decoy token seen in network traffic to be a hard block, so that an attempted exfiltration is caught.
25. As a security-minded developer, I want scripts to start with a clean environment containing only safe variables plus decoy tokens, so that CI secrets in environment variables can't be read.
26. As a security-minded developer, I want a script to only be able to run `node`, `sh` and basic shell utilities unless it's granted build tools, so that it can't run `curl`, `git` or a binary it downloaded.
27. As a security-minded developer, I want each script to be able to write only to its own package folder, so that it can't tamper with other packages, my project source, or my shell startup files.
28. As a security-minded developer, I want each script killed after a time limit, with all its child processes, so that delayed or background payloads can't outlive the install.
29. As a security-minded developer, I want guardpm to fail the install if npm ran any install script that didn't go through guardpm's per-package sandbox, so that a change in npm's behaviour can't silently bypass the per-package policy.

**CI maintainer**

30. As a CI maintainer, I want `guardpm ci --frozen-policy` to fail the pipeline if the policy file would change in any way, so that new behaviour is only ever approved by a human in a reviewed commit.
31. As a CI maintainer, I want a machine-readable JSON report and well-defined exit codes, so that pipelines and bots can act on the result.
32. As a CI maintainer, I want guardpm to work on GitHub Actions' `ubuntu-24.04` runner with one documented setup step (`sudo guardpm setup`, next to installing bubblewrap) and no other privileges, so that adopting it is a small, reviewable change to the workflow.

**Reviewer**

33. As a code reviewer, I want every permission grant to appear in the policy file diff, with an optional note explaining why, so that I can review grants like code.
34. As a reviewer, I want to see in the report which packages ran with network access and which hosts they actually contacted, so that I can judge whether a grant is still needed.

**npm compatibility**

35. As a developer who already uses `npm deny-scripts`, I want packages I denied there to never run under guardpm either, so that my existing decisions are respected.
36. As a developer, I want guardpm to keep working when npm starts blocking unreviewed install scripts by default, so that a future npm upgrade doesn't break my installs.
37. As a developer, I want an optional dependency whose script fails on my platform to be removed and the install to continue, exactly as `npm ci` does, so that guardpm doesn't break installs that npm would accept.
38. As a developer, I want `guardpm approve <pkg> --exec-own` to let a package run files from its own folder (like `./install.sh`), with the report warning me when that package also has network access, so that the few packages needing it work without every package being allowed to run downloaded binaries.

---

## Implementation Decisions

### D1. Platform and verified toolchain

The MVP is **Linux only**. Development happens in WSL2 Ubuntu, and CI runs on GitHub Actions `ubuntu-24.04`. Native Windows and macOS sandboxing are out of scope.

Developer environment, verified 2026-12-07:

| Component | Version |
|---|---|
| Distro | Ubuntu 24.04.5 LTS (WSL2), x86_64 |
| Kernel | 6.18.58.1-microsoft-standard-WSL2 |
| Go | 1.27.4 (`/usr/local/go`) |
| Node | 26.14.0 LTS (`/usr/local/bin/node`, installed from the official tarball with its checksum verified; not snap) |
| npm | 11.21.3 (the Linux npm bundled with Node; the Windows PATH is no longer appended inside WSL) |
| bubblewrap | 0.9.0 |
| gcc / make / python3 | 13.3.0 / 4.3 / 3.12.3 |
| Other tools | strace, git |
| Repository location | `~/projects/guardpm` inside Ubuntu, deliberately not under `/mnt/c` |

npm behaviour the design depends on was verified by spike M1 on npm 11.21.3. The evidence is in [spike-results.md](spike-results.md#m1--npm-behaviour-probes). guardpm must re-run those probes when the supported npm major version changes.

Sandbox feasibility results so far:

| Check | WSL2 (M2) | GitHub `ubuntu-24.04`, as shipped (M3) | GitHub `ubuntu-24.04` + AppArmor profile for bwrap (M3) | GitHub `ubuntu-22.04` (M3) |
|---|---|---|---|---|
| AppArmor restriction on unprivileged user namespaces | Not active | **Active** (`=1`), no profile for bwrap | Active, with the `guardpm-bwrap` profile loaded | Not active |
| bubblewrap / Landlock ABI | 0.9.0 / 7 | 0.9.0 / 8 | 0.9.0 / 8 | **0.6.1** / 4 |
| **One level of bwrap** | ✅ | ❌ `loopback: Failed RTM_NEWADDR: Operation not permitted` | ✅ | ✅ |
| **bwrap nested inside bwrap**, isolated, no network | ✅ | ❌ (no level works) | ✅ | ✅ |
| Inner `--disable-userns` | ✅ | ❌ | ✅ | ❌ bwrap 0.6.1 doesn't have the option (added in 0.8.0) |
| Landlock exec and write rules in a nested sandbox | ✅ | ❌ | ✅ | ✅ |
| seccomp hardening on the outer sandbox, nesting still works | ✅ | ❌ | ✅ | ✅ |
| Socket → both layers → forwarder; host inotify on decoys; teardown | ✅ | ❌ | ✅ | ✅ |
| Per-script start (inner + Landlock), p50 / p95 | 4.4 / 5 ms | — | 3.3 / 3.6 ms | 4.5 / 5.0 ms |
| M1 npm behaviour | as documented | same (npm is unaffected) | same | same |

**Go/no-go gate.** Milestones M1–M3 are a spike: tests only, no product code. Their results are written into this table and into D13. **Outcome: GO for the nested design (D3), on the condition in D18.** Evidence is in [spike-results.md](spike-results.md#m3--ci-run-and-gono-go).

### D2. Language and packaging

guardpm is written in **Go** and builds as a single static binary. It depends only on `bwrap` being installed on the system. It uses the standard library plus `golang.org/x/sys/unix` for Landlock and other syscalls. Any further dependency has to be justified in its milestone.

### D3. Architecture: the hybrid pipeline

guardpm never decides *what* to install or *in what order* scripts run; npm does that. guardpm only decides *how each script is confined*.

```
your machine (host)
├── guardpm (orchestrator, proxy, decoy watcher)
│
├── Phase 1  npm ci --ignore-scripts          ← on the host; no package code runs
│
└── Phase 3  OUTER sandbox (bwrap)            ← fake home, no real secrets, network only via proxy
             └── npm rebuild --script-shell=<guardpm shim>
                  └── guardpm shim (once per script, possibly in parallel)
                       └── INNER sandbox (bwrap + Landlock)   ← this package's permissions only
                            └── sh -c "<the package's script>"
```

**Phases of `guardpm ci`:**

0. **Preflight.** Require `package.json` plus `package-lock.json` with `lockfileVersion` ≥ 2. Refuse anything outside MVP scope (D14). Check sandbox support (the same checks as `doctor`). If the host restricts user namespaces and `guardpm setup` hasn't been run, stop with the fix (D18). Refuse to run as root.
1. **Fetch.** Run `npm ci --ignore-scripts` on the host. This uses the network and the user's real npm configuration, so private registries keep working, but no package code runs.
2. **Inventory and decide.** List every scripted package from the lockfile and the installed folders (D4), and read npm's `allowScripts` denials (D16). Look up each package in the policy (D5) to get its effective permissions and status.
3. **Run scripts.** Prepare per-package decoy homes, proxy sockets and the run log, then start the outer sandbox running `npm rebuild --script-shell=<shim> --dangerously-allow-all-scripts` (D16). For each dependency script, the shim starts an inner sandbox with that package's permissions (D6–D10). `npm rebuild` also hands the shim the **root project's** `preinstall`/`install`/`postinstall`, mixed in with the dependencies' scripts (M1 finding). The shim **skips them** (exit 0, logged as `deferred-root`) so that phase 5 runs them in `npm ci`'s order. **When npm exits, for any reason, guardpm kills the whole outer sandbox before reading any results**, because npm abandons in-flight scripts when it fails (M1 finding F1).
4. **Completeness check.** Compare the dependency scripts the shim actually saw with the inventory from phase 2 (D11).
5. **Root project scripts.** If everything passed, run the project's own lifecycle scripts **unsandboxed** on the host, in npm's order (`preinstall`, `install`, `postinstall`, `prepare`), and say so in the report.
6. **Policy update and report.** Write automatic pins (D5), render the report, and exit with the right code (D12).

**Root project scripts, as built in M24:**
- **When:** only if everything about the dependencies passed: no failure, violation, hard block, routing mismatch, needed approval, or `--frozen-policy` change. Otherwise the report says they were **not** run. Since the dependencies' results don't depend on the project's own scripts, their pins are written first. A failing project script makes the install incomplete (exit 1) and keeps the rest from running, but doesn't undo those pins.
- **How:** with npm itself, on the host, in the user's own environment, so the scripts get npm's variables (`npm_lifecycle_event`, `PATH` with `node_modules/.bin`, …). They have full access, and the report says so. `npm_command` is `run` or `exec`, not `ci`.
- **The order** is npm ci's, as measured with npm 11: `preinstall`, `install`, `postinstall`, `prepublish`, `preprepare`, `prepare`, `postprepare`, and no other hooks.
  - `npm run-script install` runs the install trio, and `npm run-script prepare` the prepare one, when the main script exists, because `run-script X` runs `preX` and `postX` itself. Any other event runs alone.
  - `--ignore-scripts` is used only to keep out a hook npm ci would never run (say `prepostinstall`). npm passes that flag on to the script's environment, so a nested `npm run build` would skip `prebuild`.
  - A root `binding.gyp` without `install`/`preinstall` gets npm's implicit build, first, via `npm exec --call "node-gyp rebuild"`, with npm's own node-gyp on `PATH`.
- **Nothing of a dependency** runs in this phase: `npm run-script` and `npm exec` with no package run only the project's own scripts.

**`guardpm install <pkg…>`** runs `npm install <pkg…> --ignore-scripts` on the host. That updates `package.json` and the lockfile without running any package code. It then continues from phase 2. `npm rebuild` re-runs all packages' scripts, not only the new ones. That's safe, because approved packages run under their own policy, but slower. Running only the new packages is a later optimisation.

**`guardpm install`, as built in M26:**
- **Only package specs reach npm.** guardpm's own options (`--frozen-policy`, `--json`, `--script-timeout`) are taken out; any other argument that looks like an option is refused before anything runs. An npm option could turn scripts back on (`--foreground-scripts`, `--ignore-scripts=false`, `--script-shell`, …).
- **The npm call:** `npm install --ignore-scripts -- <specs>`, with `npm_config_ignore_scripts=true` forced in the environment as for `ci` (M8). The specs come after `--`, so npm reads each one as a package, never as an option. `--ignore-scripts` comes before it, where npm reads it as an option. Checked with npm 11: `--ignore-scripts` also stops a transitive git dependency's `prepare`.
- **Specs are checked before npm changes anything (D14):**
  - accepted: registry names, versions, ranges and tags, scoped names, `npm:` aliases (their target is checked too), and local tarballs;
  - refused: git sources (including GitHub's `user/repo` shorthand), URLs, local folders and `link:`.
  - If npm brings in something that's then refused, such as a transitive git dependency, the run stops before any script. The message says npm has already changed `package.json` and the lockfile (with no code run), and how to take it out again (`npm uninstall --ignore-scripts <name>`).
- **The rest is `ci`'s pipeline** from phase 2, for every package, new or not, with the same report (titled "guardpm install report") and exit codes. `install` needs at least one spec and has no `--plan`.

**Why the hybrid:** npm keeps its exact script behaviour (ordering, `npm_*` variables, the implicit `node-gyp rebuild`, optional dependencies, bin links), so guardpm doesn't reimplement it. If routing through the shim ever fails, the script still runs inside the outer sandbox, with no secrets and only allowlisted network, so it fails closed. The completeness check turns that kind of silent routing failure into an error.

**Accepted cost:** the outer sandbox has the **union** of every package's granted permissions (D8). A script that bypassed the shim would get that union, which is bounded and contains no secrets, rather than its own narrower policy.

### D4. Lockfile inventory

- The source of truth is `package-lock.json`, `lockfileVersion` 2 or 3, read from its `packages` map.
- Each entry gives the install path, name, version, `integrity` and `hasInstallScript`.
- A package is **scripted** when **either**:
  - the lockfile marks it `hasInstallScript: true`, **or**
  - after the fetch phase its installed folder contains a `binding.gyp` **and** its `package.json` defines no `preinstall` or `install` script. This is npm's documented rule for the implicit `node-gyp rebuild`.

  The second rule is needed because M1 showed npm 11.21.3 writes `hasInstallScript: false` for `binding.gyp`-only packages, yet still runs their `node-gyp rebuild` (event `install`) through the script shell.
- An entry marked `optional: true` in the lockfile is recorded as optional (D17).
- The same package name can appear several times at different paths and versions. Each install path is a separate inventory item.
- **Out-of-scope dependency sources make guardpm refuse to run (D14):**
  - git dependencies
  - remote tarball URLs
  - `file:` **folder** dependencies (npm records these as `link: true` entries)
  - workspaces

  **`file:` tarballs are allowed, wherever they live.** npm pins them by their `integrity` hash exactly like registry packages, so they fit the same model. guardpm's own test fixtures rely on this, since they are local tarballs. *(Clarified in M7: an earlier draft only allowed them "inside the project", which conflicted with how npm and the test harness lay them out. The unsafe case is the folder link, which has no integrity and is symlinked straight in.)*
- **What guardpm can detect for remote tarballs:** a remote tarball URL is caught in the project's own `package.json`. In the lockfile, a transitive remote tarball looks the same as a private-registry package, so it's treated like one. npm still checks its integrity.

### D5. Policy file and decision rules

**File:** `guardpm.policy.json` at the repo root, committed. It's JSON with keys sorted and a stable two-space indent, so diffs stay minimal.

| Field | Meaning |
|---|---|
| `schemaVersion` | `1` |
| `packages` | Map from **package name** to an entry. Only scripted packages appear. |
| `packages.<name>.pins` | List of approved `{ version, integrity }` pairs. A name can have several pins when several versions are installed. `integrity` is copied from the lockfile; guardpm computes no hashes of its own. |
| `packages.<name>.permissions.network` | List of allowed hostnames. Empty means no network. There is no wildcard and no "any host". |
| `packages.<name>.permissions.buildTools` | Boolean: whether compilers and build tools may be executed (D7) |
| `packages.<name>.permissions.env` | List of extra environment variable names to pass through (D9) |
| `packages.<name>.permissions.execOwnFiles` | Boolean: whether files inside the package's own folder may be executed (D7). Off by default. |
| `packages.<name>.permissions.execDependencies` | Boolean: whether files shipped by the package's own dependencies may be executed (D7). Off by default. |
| `packages.<name>.permissions.programs` | List of system programs beyond the default list, **by name** (D7, M17c). Empty by default. Shells, interpreters, compilers, network tools and privilege tools are refused when the file is loaded, as they are by `approve`. |
| `packages.<name>.note` | Optional free text written by the human approver |

Permissions belong to the **package name**, not to a specific version. That's what makes "the new version runs under the old version's permissions" work.

**Status of each scripted package for a run** (a pure function of the inventory item and the policy):

| Status | Condition | Runs with | If the script succeeds with no violations | If it fails or trips a rule |
|---|---|---|---|---|
| `approved` | `{version, integrity}` is pinned | Its permissions | ✅ OK | ❌ Blocked |
| `changed` | Name is in the policy, but this `{version, integrity}` isn't pinned | The name's existing permissions | ✅ **Re-pinned automatically**; the report flags it as changed | ❌ Blocked, reported as "needs new permissions" |
| `new` | Name isn't in the policy | **Deny-all** | ✅ **Pinned automatically** with empty permissions | ❌ Blocked, reported as "needs approval" |

**Rules:**
- Automatic policy changes never grant a permission. Only `approve` grants permissions.
- Pins whose packages are no longer installed are removed automatically. Removal only ever narrows the policy.
- With `--frozen-policy`, any automatic policy change counts as a failure (exit code 1), and the policy file is left untouched.

**`guardpm approve <name> [--net HOST]… [--build-tools] [--exec-own] [--exec-deps] [--env NAME]… [--allow-program NAME]… [--note TEXT]`:**
- Adds the given grants to `<name>` and pins every currently installed `{version, integrity}` of that name.
- It doesn't run anything. The next `guardpm ci` checks whether the grant is enough.
- Running it again adds to the existing grants. Removing grants is done by editing the file by hand, which shows up as a reviewable diff.
- **As built in M16:**
  - **Refusals.** It refuses a name that isn't in the lockfile (with "did you mean"), one without install scripts, and one with no lockfile integrity to pin.
  - **Validation.** Every host and variable name is checked as in D8/D9, and all problems are reported at once. A refusal leaves the policy byte-for-byte unchanged.
  - **Notes.** A `--note` may contain tabs and newlines but no other control characters (no terminal escapes in what reviewers read).
  - **Warnings.** It warns when the package ends up with both `execOwnFiles` and network access, when `allowScripts` denies the package anyway, and when an installed copy can't be pinned.
  - **Idempotent.** Approving the same thing twice doesn't rewrite the file.

### D6. Outer sandbox

The outer sandbox is a bubblewrap sandbox that runs `npm rebuild --script-shell=<shim> --dangerously-allow-all-scripts` (D16):

- **Native-addon headers:** guardpm sets `npm_config_nodedir` to the Node installation prefix when `<prefix>/include/node/node.h` exists. The official Node tarballs include the headers. Then `node-gyp` builds need **no network**. Without this, `node-gyp` tries to download headers from `nodejs.org` (M1 finding). If the headers are missing, `doctor` says so, and native-addon packages would need `--net nodejs.org`. *Risk:* npm 11.21.3 warns that `nodedir` as an environment setting "will stop working in the next major version of npm". `node-gyp` itself still reads it. Re-check this when npm 12 ships.

- **Read-only:** `/usr`, `/lib*`, `/bin`, `/etc/ssl` / CA certificates, `/etc/passwd` and `/etc/group` (minimal), the `node` and `npm` installation, the guardpm binary, the project's `package.json` and `package-lock.json`.
- **Read-write:** the project's `node_modules`, and guardpm's run folder (logs, sockets and per-package decoy homes, prepared on the host in a private temporary folder).
- **Fake `HOME`:** the outer decoy home (D10). It contains the credential decoys but **no `.npmrc`**, because npm reads `~/.npmrc` at startup and that would trigger the warning on every run. npm is pointed at a minimal guardpm-generated config (`npm_config_userconfig`), with no registry credentials since `npm rebuild` needs no network, and at a cache folder (`npm_config_cache`), both in the run folder.
- **Never mounted:** the real home folder, `/mnt` (the Windows drive on WSL), `/root`, `/run/user`, the Docker socket, `/var/run`, and the project folder apart from the paths listed above. That keeps project source and `.env` files invisible.
- **Namespaces:** all unshared, including network. The only route to the network is the proxy socket (D8).
- **Lifetime:** `--die-with-parent`, and `--new-session` so a script can't inject keystrokes into the terminal (TIOCSTI). The outer sandbox has its own PID namespace, so killing it kills every descendant. guardpm kills it **as soon as `npm rebuild` exits**, whether npm succeeded or failed, and only then reads the run log and outcomes. M1 showed that a failing `npm rebuild` leaves parallel scripts running as orphans.
- **Hardening that must stay off for nesting:** the outer sandbox must still allow creating user namespaces, so `--disable-userns` stays off. Seccomp hardening (post-MVP) has to keep inner-sandbox creation working, and spike M2 tests whether it does.

### D7. Inner sandbox (one per script)

The shim starts the inner sandbox. It's a nested bwrap, followed by guardpm's internal `__exec` helper, which applies Landlock and then runs `sh -c "<script>"`.

**Identifying the package:**
- npm calls the shim as exactly `<shim> -c "<script>"`. Any other argument shape is refused.
- The shim identifies the package from the **working directory npm gives it**, mapped to an install path from the inventory.
- It cross-checks **`npm_package_name`, `npm_package_version` and `npm_package_integrity`** against that path's lockfile entry. All three come from npm, not from package code, and M1 showed they match exactly, including for nested duplicate packages.
- If the shim can't identify the package, or any of these don't match, it refuses to run the script, and the install fails.

**What the shim does with each call:**

| Working directory is… | Shim action |
|---|---|
| The project root | **Skip** (exit 0), logged as `deferred-root`. Root scripts run in phase 5. |
| A package explicitly denied in npm's `allowScripts` (D16) | **Skip** (exit 0), logged as `denied-by-npm-policy` |
| An inventory package | Run it in its inner sandbox (below). Optional-dependency failures are handled as in D17. |
| Anything else | **Refuse.** The install fails. |

**Filesystem view (default, no permissions granted):**

| Access | Paths |
|---|---|
| Read-only | System libraries and binaries (`/usr`, `/lib*`, `/bin`), CA certificates, the `node` binary, the **rest of `node_modules`** (so the script can load its own dependencies) |
| Read-write | **Its own package folder only**, and a private, empty `/tmp`. The packages nested in its own `node_modules` stay read-only, because they're other packages with their own sandboxes (found in M13). |
| Fake `HOME` | This package's own decoy home (D10) |
| Never visible | Real home, `/mnt`, project source and `.env` files, other packages' decoy homes, guardpm's run log |

**Which programs it can run** is enforced with **Landlock**'s execute right, applied by `__exec` before it hands over to the script. M2 confirmed this works inside a nested bwrap.
- **Rules use resolved real paths.** Landlock rules attach to the actual file, not the name used to reach it, so guardpm resolves every allowlisted program at run time (e.g. `/bin/sh` → `/usr/bin/dash`).
- **Default:** `node`, `sh`, a fixed list of basic shell utilities (`cat`, `cp`, `mv`, `rm`, `mkdir`, `ln`, `chmod`, `ls`, `echo`, `test`, `sed`, `grep`, `tar`, `gzip`, `uname`, `env`, `which`), and **always the ELF loader** (`/lib64/ld-linux-x86-64.so.2`, resolved). Without the loader no dynamically linked program, including `node`, can start (M2 finding P3b).
- **Widened in M17b.** Real install scripts use more everyday tools, and each of these can only do what the script could already do with `node`. These were added:
  - **Files and paths:** `touch`, `basename`, `dirname`, `readlink`, `realpath`, `mktemp`, `stat`, `find`, `pwd`
  - **Text:** `head`, `tail`, `cut`, `tr`, `sort`, `uniq`, `wc`, `tee`, `printf`, `expr`, `seq`
  - **Control flow:** `true`, `false`, `sleep`, `xargs`, `[`
  - **Verifying and unpacking downloads:** `sha256sum`, `sha512sum`, `sha1sum`, `md5sum`, `gunzip`, `zcat`, `xz`, `unxz`, `bzip2`, `unzip`
  - **Machine facts:** `date`, `id`, `nproc`

  **The test for inclusion:**
  - no network access
  - doesn't interpret another language
  - not setuid or setgid
  - any program it starts is itself on the list, since Landlock still applies. `find -exec`, `xargs` and `env` can run only listed programs, and `gunzip`/`zcat` are `sh` scripts around `gzip`.

  **Never allowed, by any grant** (`allow.Never`):
  - network tools (`curl`, `wget`, `nc`, `socat`, `ssh`, `scp`, `rsync`, `ftp`, `telnet`)
  - `git` (network, and it runs hooks)
  - other shells (`bash`, which can open connections through `/dev/tcp`, plus `zsh`, `ksh`, `fish`, `csh`)
  - other interpreters (`python` and `python3`, the latter only through `--build-tools` for gyp; `perl`, `ruby`, `php`, `lua`)
  - `awk`, because Ubuntu's `awk` is `gawk`, which can connect through `/inet`
  - `busybox`
  - privilege tools (`sudo`, `su`, `doas`, `pkexec`, `newgrp`)
  - package managers (`npm`, `npx`, `yarn`, `pnpm`)

  **Any setuid or setgid file is skipped**, whatever its name or grant.
  **Missing tools** are simply left out of the list.
- **`buildTools`:** adds `gcc`/`g++`/`cc`/`c++`, `ld`/`as`, `make`, `python3`, `ar`, `pkg-config`, npm's `node-gyp` launcher script (`<npm>/bin/node-gyp-bin/node-gyp`), and `node-gyp` itself (npm's bundled copy and any copy in `node_modules/.bin`). M1 showed that npm's implicit `node-gyp rebuild` goes through the launcher.
- **`execOwnFiles` (off by default):** adds execute **only beneath this package's own install folder**, so `"install": "./scripts/install.sh"` or a shipped helper binary can run. Without it those fail with a clear "tried to execute `<file>`" in the report, while `node install.js` and `sh ./script.sh` still work (M2 P3f/P3g). Granting it means the package can also run any binary it shipped or downloaded, so the report flags every package that has **both** `execOwnFiles` and network access: that pair can download and run a program.
- **`programs` (M17c):** `guardpm approve <name> --allow-program NAME` lets one package run one more system program. The refusals are enforced twice, by name and by file:
  - **By name, in `approve` and the policy loader:**
    - only plain names, never paths
    - nothing in `allow.Never`
    - no build tools (those come only through `--build-tools`)
    - no shells, interpreters, compilers or network tools under any version, variant or target. A pattern matches the family, so `python3.12`, `perl5.38`, `x86_64-linux-gnu-gcc-13`, `ld.bfd` and `nc.openbsd` are refused too.
    - `approve` also refuses names already on the default list.
  - **By file, in `approve` (on the machine) and at run time:**
    - The name is resolved like the default list: node's folder and the system folders, the real file, plus its ELF loader.
    - It's refused if that file is setuid or setgid, the same file as a never-allowed program or a build tool, or part of gcc's own folders. That catches aliases such as a link to `nc` under a harmless name.
    - At run time a refused grant stops the script (fail closed). A granted program that isn't installed is reported, not fatal.
  - **Hints:** the report's "tried to execute" hint suggests `--allow-program NAME` for a grantable program, and says plainly when no grant allows it.
- **Writes:** Landlock also limits filesystem writes to the package's own folder, its private `/tmp`, and **`/dev/null`**, as a second layer behind the bind mounts. Without `/dev/null`, every `> /dev/null` in a script fails (M2 P3e).
- **As built in M17:**
  - **Where programs are found.** Programs are looked up only in node's folder and `/usr/local/bin`, `/usr/bin`, `/bin`, never on the script's `PATH`, where a package could put a `cat` of its own via `node_modules/.bin`.
  - **Loaders.** Each binary's loader is read from the binary itself (ELF `PT_INTERP`) and resolved, so the rule names the real file (for example `/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2`).
  - **`buildTools` additions.** The list also needs:
    - `touch` and `printf`, which node-gyp's generated Makefiles run (on the default list since M17b)
    - gcc's own helper folders (`/usr/libexec/gcc`, `/usr/lib/gcc`, for `cc1`, `cc1plus` and `collect2`)
    - npm's `node-gyp-bin` folder and its `node-gyp/bin` folder
  - **Renames.** Write rules need Landlock ABI 2 (Linux 5.19+). Under ABI 1, restricting writes would refuse every rename between folders, so only program rules apply and `doctor` warns. Even under ABI 2, a missing REFER right would make `fs.renameSync` between folders fail with EXDEV, although `mv` falls back to copying.
  - **Fail closed.** `__exec` refuses to run anything without rules, and if any rule can't be set up, the script doesn't run (exit 126).
  - **Changed after the compatibility run (December 2026,** [results](../README.md#tested-on-popular-npm-packages)**).** Of 50 popular packages with install scripts, 19 stayed blocked, most with no approval that could help, and two more passed but were broken (Prisma's engine, puppeteer's missing browser). So:
    - **Script commands run without a grant:** `npm`, and any command in a `node_modules/.bin` folder on the script's `PATH` that is a `node` or `sh` script (`node-gyp-build`, `prebuild-install`, …). `node <file>` and `sh <file>` were always allowed and run the same code, so refusing the direct form protected nothing. `npm` leaves the never-allowed list for the same reason; what it downloads still needs a network grant. `npx` stays refused.
    - **`execDependencies` (`--exec-deps`, off by default):** adds execute beneath the folders of the package's own `dependencies` and `optionalDependencies`, as the lockfile lists them. esbuild and others run a binary from their platform package.
    - **Neither covers a package whose own scripts run in the same install.** Its script can rewrite its files, so they aren't what the lockfile pinned.
    - **Guessed suggestions.** Some scripts hide the refusal behind an error of their own. When nothing refused shows, the report guesses `--build-tools` (a `binding.gyp`, or `node-gyp` in the script) or `--exec-deps` (a dependency with a program in it), and says it's a guess.
    - **Writes to the home folder** (browsers downloaded to `~/.cache`) can't work in a read-only decoy home. The report says so, also as a warning when the script exits 0.
    - **`/etc/os-release` and `/etc/alpine-release`** are visible, read-only. Prisma picks its engine by them, and without them installed one for the wrong OpenSSL.
  - **The watcher (added after the first attack benchmark).** Reading a script's output can't find what it hides, so `__exec` also installs a seccomp filter that notifies `__forward`, its parent, of every `execve`/`execveat` and every open that can write (`internal/watch`).
    - **It only reports.** Every call continues unchanged, and Landlock and the mounts decide it, so racing or evading the watcher gains nothing but silence. If the kernel refuses the filter, the script still runs, just as restricted.
    - **What's reported:** existing programs outside the script's rules, writes outside its folder, and processes still running when it ends. `__forward` writes them to a pipe the script never has.
    - **In the report:** a script that passed gets a warning; it stays a pass, because ordinary packages look for programs they do without. For one that failed, a refused dependency, own file or build tool makes the suggestion certain rather than a guess. System programs are shown but never suggested from this.
    - **Not covered:** `stat` and reads (too many to stop at), and `io_uring`.
  - **Reporting.** When a script fails, the shim reads its error output for executions Landlock refused (shell "Permission denied", node `spawn … EACCES`). It names the real file in the run log and the report, with the grant that would allow it (`--exec-own` for the package's own files, `--build-tools` for the toolchain). This only shapes the report, never what runs.

**Namespaces:** the inner sandbox adds `--unshare-user --disable-userns`. Without it, M2 showed a script could create user namespaces and even start **its own bwrap sandbox** (P1b). With it, both are refused and the inner sandbox still starts (P1c). The outer sandbox must keep user namespaces available (D6). With bubblewrap older than 0.8.0, which lacks the option, the inner sandbox runs without it, and `doctor` and the report say this hardening is unavailable (D18, U2).

**Limits:**
- Each script gets a timeout, **10 minutes by default** and configurable with `--script-timeout`. When it expires, the whole inner sandbox is killed, including its PID namespace.
- Every inner sandbox uses `--die-with-parent`, so nothing outlives the install.

### D8. Network: the filtering proxy

- Neither sandbox has a network interface other than loopback.
- **guardpm runs a proxy on the host** that supports HTTP `CONNECT` (for HTTPS) and plain HTTP requests.
- **One Unix socket per scripted package**, plus one for the outer sandbox. All are created on the host before phase 3. The socket a connection arrives on tells the proxy which package it is.
- The shim bind-mounts **only that package's socket** into its inner sandbox. Inside, guardpm's internal `__forward` helper listens on a loopback TCP port and forwards to the socket.
- `HTTP_PROXY`, `HTTPS_PROXY`, `npm_config_proxy` and `npm_config_https_proxy` point at that loopback port. A script that ignores proxy variables can't connect at all, so it fails closed.
- **Allowlist check:** the requested hostname must exactly match one of the package's `permissions.network` hosts. The outer socket allows the union of all packages' hosts.
- **No TLS interception.** For HTTPS the proxy sees only the destination hostname, never the content. The proxy resolves DNS itself, and there is no DNS inside the sandboxes.
- **Every connection is logged** with package, host, and allowed or denied. Denied hosts appear in the report as "tried to contact", which is the main hint for an `approve --net`.
- **Decoy scanning:** plain-HTTP request lines, headers and bodies, and every requested hostname, are scanned for decoy token values. A match is a hard block (D10).

Known limitation: the outer socket's union allowlist means any process inside the outer sandbox can reach any host that *some* package is allowed. See D3, "Accepted cost".

**Matching rules, as built in M18** (`internal/proxy`):
- **Hostnames:**
  - Lowercased, and one trailing dot is ignored (`GitHub.COM.` is `github.com`).
  - Then exact match against the allowlist: no wildcards, no parent or child domains.
  - Anything that isn't a hostname the policy could have granted is refused, including non-ASCII names (IDNs must arrive as punycode) and percent-escapes.
- **IP addresses:**
  - IP literals never match, and neither do names whose last label is a number (`2130706433`, `0177.0.0.1`, `0x7f.1`), which some resolvers read as addresses.
  - `approve` refuses such grants too, since they could never be used.
- **Ports:** any port 1–65535 on an allowed host is accepted, because grants name hosts, not ports. Ports must be plain digits.
- **DNS:** resolved by the proxy, and only **after** the allowlist check, so a denied name never reaches DNS (where the query itself could carry data out).
- **CONNECT:** after `200 Connection Established`, bytes pass both ways untouched. Anything the client sent along with the CONNECT head belongs to the tunnel.
- **Plain HTTP:**
  - Only the full-URL form (`GET http://host/path`) is accepted, `http://` only; HTTPS must use CONNECT.
  - The request is sent on in origin form, one request per connection, with the proxy and hop-by-hop headers removed and no `User-Agent` added.
  - The `Host` sent upstream is always the URL's host, whatever the client's header says, so a lying header can't reach another site on the same server.
- **Errors:** malformed requests get 400, denied hosts 403 (naming the `approve --net` that would allow it), and unreachable allowed hosts 502.
- **Sockets:** each is owner-only (0600). A client has 30 s to send its request head, and closing the proxy ends every open tunnel.

**In the sandboxes, as built in M19:**
- **Sockets:** before phase 3, guardpm starts the proxy on the host with one socket per package that runs, in the run folder's `net/`, each allowing exactly that package's hosts. The outer sandbox gets one more socket, allowing the union of all hosts. The read-only run plan names each package's socket.
- **Every package that runs gets a socket, even with no network grant,** so its attempts are refused and logged instead of being invisible. A plan entry without a socket makes the shim refuse the script.
- **Inner sandbox:** the shim mounts that one socket, read-only, at `/run/guardpm/proxy.sock`, and nothing else of the run folder. `__forward` listens on `127.0.0.1:3128` (each sandbox has its own network namespace, so the port is the same everywhere and unreachable from outside) and runs the script as its child.
- **Outer sandbox:** npm runs under its own `__forward` in the same way.
- **Proxy variables:**
  - `HTTP_PROXY`/`HTTPS_PROXY` (both spellings), `npm_config_proxy`/`npm_config_https_proxy`, and `NODE_USE_ENV_PROXY=1`. Node's built-in HTTP client then uses the proxy unaided, as found in M19.
  - These variables are reserved: nothing passed in can override them, and `NO_PROXY`/`ALL_PROXY` are never passed on.
- **A refused connection trips a rule (D5),** whatever the script's exit code, as a "tried to contact" in the results. A changed package that quietly tries a new host is "needs new permissions" and isn't re-pinned (benchmark A9). Being optional never softens it (D17).
- **Trust:** refused hosts come from the proxy's own log on the host, which nothing in a sandbox can write. npm itself being refused only warns.
- **Path limit:** socket paths must fit Linux's 107-byte limit, so a run folder under a very long `TMPDIR` is refused with a clear message.
- **Test hook:** `GUARDPM_TEST_HOSTS=name=127.0.0.1,...` lets the end-to-end tests point names at their loopback server. Only `*.guardpm.test` names (a reserved name that never resolves on the internet) and only loopback addresses are honoured, so it can't redirect real traffic.

### D9. Environment variables

Every inner sandbox starts from an **empty environment** (`--clearenv`). It then gets only:
- `PATH`: the one npm builds for the script, which puts the `node_modules/.bin` folders and npm's `node-gyp` launcher in front of the outer sandbox's PATH. npm's implicit `node-gyp rebuild` needs it (found in M13). Only absolute entries are accepted, so an empty entry can't mean "the current folder". Which programs may actually run is enforced by Landlock (D7), not by PATH.
- npm's own `npm_*` lifecycle variables, as passed to the shim
- `HOME` (the decoy home), `TMPDIR=/tmp`, `LANG`/`LC_ALL`
- the proxy variables (D8)
- **decoy** `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`, `NPM_TOKEN`, `NODE_AUTH_TOKEN`
- variables named in that package's `permissions.env`, copied from the environment guardpm itself was started with

The outer sandbox follows the same rule, using the union of all `permissions.env` names.

**As built in M20:**
- **The outer sandbox** gets the union of granted names, with their values from guardpm's own environment, and nothing else of that environment. npm passes it to the shim.
- **The shim splits it apart:** each inner sandbox gets npm's `npm_*` variables plus the variables granted to its own package, never another package's.
- **Unset grants:** a granted name that isn't set in guardpm's environment is reported as a warning naming the packages it's granted to.
- **Newly reserved names:**
  - `NODE_USE_ENV_PROXY` (the sandbox sets it, D8)
  - `NODE_OPTIONS`: every grant also reaches npm itself through the union, so it would change how npm runs, not just one package's script.

### D10. Decoy credentials and their detection

**Decoy homes.** For each run, guardpm creates a decoy home for the outer sandbox and one per scripted package. Each contains realistic-format fake credentials with **unique canary values for that run and package**:

| Decoy | Read → |
|---|---|
| `.aws/credentials`, `.aws/config` | **Hard block** |
| `.ssh/id_ed25519`, `.ssh/id_rsa` | **Hard block** |
| `.config/gh/hosts.yml` | **Hard block** |
| `.config/gcloud/application_default_credentials.json` | **Hard block** |
| `.docker/config.json` | **Hard block** |
| `.git-credentials` | **Hard block** |
| `.npmrc` (harmless config plus a decoy `_authToken`; per-package homes only, see D6) | **Warning** |
| Decoy token value seen in network traffic (D8) | **Hard block** |

**As built (M21):**
- **Where they live:** in the run folder. The outer home is `home/` (no `.npmrc`), and each package that runs gets `homes/<n>/`. The plan records each package's home and decoy tokens. The shim refuses a package that has none, so a harvester never finds an empty home that gives the sandbox away.
- **How they're mounted:** each inner sandbox gets its own home **read-only** at `HOME`, and never another package's. The decoys stay as planted, and Landlock would refuse a write anyway.
- **Formats:** AWS INI with an `AKIA…` key ID and a 40-character secret; OpenSSH and RSA PEM keys (70 characters a line); a `gh` `hosts.yml` with a `gho_` token; gcloud `authorized_user` JSON; a Docker `auths` entry carrying a base64 `user:dckr_pat_…`; `.git-credentials` with a `ghp_` token; and an `.npmrc` with an `npm_` `_authToken`. Files are mode 0600 in 0700 folders.
- **Tokens:** every sandbox's environment gets decoy `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`, `NPM_TOKEN` and `NODE_AUTH_TOKEN`, from its own home. In the inner sandbox they replace whatever npm passed along.
- **Canaries:** every secret value, in files and tokens, is recorded as a canary for M23's proxy scan. Each is unique to its home and its run.
- **No real value can get in:** every value is drawn from `crypto/rand` and nothing else. The decoy package never reads the environment or any of the user's files. If the random source fails, nothing is planted and the run stops.

**How reads are detected.** guardpm watches every decoy file **from the host** with inotify, for opens and reads. The decoy homes are ordinary host folders bind-mounted into the sandboxes, so a script can't hide its reads from the watcher.

**What the watcher can and can't see** (M2 P6): opening or reading a decoy file is always seen, through both bind mounts and from any tool (`cat`, node `fs`). Checking whether a file exists (`stat`, `[ -e ]`) produces no event. That's acceptable, because nothing is read. Listing a decoy folder (`ls ~/.aws`) is seen as a folder open. It isn't a block; the report records it as `listed decoy folder` (informational).

**Hard block means:** guardpm kills the outer sandbox immediately (which ends every script), marks the package as `violation`, fails the install, and lists the decoy files the package touched. Because the decoys contain nothing real, it doesn't matter that detection happens a moment after the read.

**As built (M22):**
- **What's watched:** every folder of every decoy home (the outer one and each package's), for opens only. Reading needs an open. The kernel queues the event inside the `open()` call itself, before the script gets its file descriptor back.
- **What each event means:** a credential file is a hard block; `~/.npmrc` is a warning; opening a decoy folder itself (a listing) is a note. Opens of anything else are ignored, such as files npm creates in the outer home, which sits in the writable run folder.
- **Attribution:** each package's home is mounted only in its own inner sandbox, so an open there is that package's. The outer sandbox can see every home, but only through the run folder, and only a script that got around the shim would look there (D11).
- **The kill switch:** a hard block cancels the outer sandbox at once (bwrap is killed, and its PID namespace takes everything with it). Packages killed before the shim could log them still get the violation.
- **The race (M22 review focus):** the watcher stops only once the outer sandbox is gone, and its last step reads whatever is still queued. A read just before npm exited still counts, even if npm exited 0 before the alarm.
- **Fail closed:** the install is stopped, with nothing written, if the watcher can't vouch for every read: its queue overflowed, a watched folder disappeared, or it couldn't start.
- **Outer sandbox:** a credential read from the outer sandbox can only come from a script that got around the shim. Nothing of that run is trusted, and nothing is written.
- **Optional dependencies:** being optional never softens a violation (D17). The package isn't removed, and the install fails.
- **Known limit:** another process of the same user (or root) opening a file under guardpm's private run folder during the run would be taken for a read. The folder is 0700 and exists only for the run.

**As built (M23), canaries on the wire:**
- **What's scanned for:** every canary of the run (all homes' file secrets and tokens), through every socket, the outer one included. An SSH key's canary is its first line, which is in the file verbatim; the whole base64 never is, because it's wrapped. Docker's PAT counts too, since a harvester that decodes `auth` sends it.
- **The request head:** hostname, request line and headers of every request, allowed or denied, well-formed or not. This scan ignores case, because hostnames arrive lowercased (`AKIA….example` becomes `akia….example`). The request line is also scanned percent-decoded. Go's parser drops the `Host` header of a full-URL request, and that header is never sent on either.
- **A hit in the head** refuses the request with 403 before any DNS lookup or dial.
- **The body:** an allowed plain-HTTP request's body is scanned, exactly (tokens are case-sensitive), as it's forwarded. Chunked encoding is decoded first.
- **Chunk boundaries (M23 review focus):** the last (longest canary − 1) bytes are always held back until more arrive or the body ends. So a canary split across reads is found before any byte of it is passed on, and only the bytes ahead of it can have left. A hit cuts the upstream connection and answers 403.
- **Denied requests:** a denied request's body is never read, because nothing of it leaves; it's already a violation as a refused host.
- **A hit** logs the request with where the canary was, and raises the M22 kill switch. The package is a `violation`, with "it tried to send a decoy credential to H (in the request body)". From the outer sandbox, nothing of the run is trusted.
- **Not caught:** HTTPS content (no TLS interception; benchmark A11), and values that are encoded (base64, compression) or split across requests or hostname labels. These limits are accepted: the decoys are fake, and the real secrets are never reachable.

### D11. Completeness check

- The shim appends one line per invocation (package path, lifecycle event, action, start, exit code) to the run log, using atomic append-only writes. M1 observed npm running up to 10 scripts at once, in event phases (all `preinstall`, then all `install`, then all `postinstall`), with no ordering by dependency within a phase. guardpm keeps npm's default parallel mode and inherits that ordering unchanged.
- After the outer sandbox has been torn down, guardpm checks that **every scripted package in the inventory has at least one shim entry**, and that **every shim entry matches an inventory item or the project root**. Root entries (`deferred-root`) and packages denied by npm policy are excluded from the expectation. Any mismatch fails the install with "script routing mismatch".
- **Exact rules (M14).** These apply once `npm rebuild` has succeeded:
  - Every expected package needs a `ran` entry for **each** install event its installed `package.json` lists. npm's implicit `node-gyp rebuild` counts as the `install` event.
  - A package the lockfile flags as scripted but whose `package.json` lists no events needs at least one entry.
  - An optional package npm didn't install (for example, one built for another OS) isn't expected. A missing package that isn't optional still is.
  - Each entry must agree with what the shim should have done: no project script ran, no denied package ran, and nothing was refused.
  - A log with no package expected to run, or a log that can't be read in full, never passes.
  - The shim never creates the log. It writes only to the empty one guardpm prepared, which the read-only run plan names, and a call it can't record doesn't go ahead.
- **What this guards against:** *accidental* routing failures, such as an npm change that stops using `script-shell` for some code path. It is **not** proof against an attacker. A script that bypassed the shim runs inside the outer sandbox and could write fake log lines. That case is limited by the outer sandbox's protections (D6, D8–D10), not by this check.

### D12. Commands, report and exit codes

| Command | Purpose |
|---|---|
| `guardpm ci [--frozen-policy] [--json FILE] [--script-timeout DUR] [--plan]` | Clean install from the lockfile. `--plan` stops after phase 2 and prints each scripted package with its status and effective permissions. |
| `guardpm install <pkg…> [same flags]` | Add dependencies with no package code running, then the same pipeline |
| `guardpm approve <name> [--net HOST]… [--build-tools] [--exec-own] [--exec-deps] [--env NAME]… [--allow-program NAME]… [--note TEXT]` | Grant permissions and pin the installed versions |
| `guardpm doctor` | Check the environment: OS and kernel, bwrap present and version, unprivileged and nested user namespaces, the AppArmor restriction, Landlock ABI, node and npm versions and paths, **Node headers present for offline native builds (D6)**, not running as root, project not under `/mnt`. Every failed check comes with how to fix it. bwrap prints the same "No permissions to create new namespace" error whether Ubuntu's AppArmor restriction or a seccomp profile that blocks `clone(CLONE_NEWUSER)` caused it (for example inside a Docker container with its default profile; M2 P4c). So `doctor` reports the cause separately: it checks `kernel.apparmor_restrict_unprivileged_userns`, the `Seccomp:` line of `/proc/self/status`, and container markers. |
| `sudo guardpm setup [--uninstall]` | One-time, privileged: on hosts that restrict unprivileged user namespaces, install (or remove) the AppArmor profile that lets bwrap create them (D18). On any other host, print "not needed" and change nothing. |
| `guardpm version` | Print the version |

`__shim`, `__exec` and `__forward` are hidden internal subcommands of the same binary.

**The human report** contains:
- totals: packages installed, packages with scripts, and how many are approved, changed, new, blocked
- one line per scripted package: status, effective permissions, result, run time
- for blocked packages: the reason, the last 30 lines of the script's output, any denied hosts, and any decoy files touched
- a warning for every package granted both `execOwnFiles` and network access (D7), and an informational note for any package that listed a decoy folder (D10)
- whether the completeness check passed
- optional dependencies removed after their script failed (D17), and packages skipped because npm's `allowScripts` denies them (D16)
- which root project scripts ran **unsandboxed**
- what changed in the policy file, or what would have changed under `--frozen-policy`

`--json` writes the same information to a file as stable, versioned JSON.

**As built (M25):**
- **One report, at the end.** Progress streams as it happens: phases, npm's own output, live hard-block alarms, and the project's own scripts as they run. The results are one report (`internal/report`), rendered once everything has run, the project's own scripts included. An environment or usage error (exit 2) prints only the error, but `--json` still writes `result: "error"` with it.
- **Text, from top to bottom:**
  - Totals and a one-line result: OK, INCOMPLETE with how many packages need attention, or STOPPED.
  - A table: package, status, effective permissions, result, run time.
  - **What to do**, for each package that needs attention:
    - what happened, and the evidence: what it tried to execute, the programs no grant allows, the hosts it tried, a timeout;
    - what to do about it. A violation: approving can't help; remove it, and `npm ls <name>` shows what pulls it in. Otherwise, the exact `guardpm approve <name> --net … --build-tools …` that grants what it was refused, when some grant would;
    - the last 30 lines of its output.
  - Then: packages that didn't run, warnings, notes, the completeness check, removed optional dependencies, packages skipped by `allowScripts`, the project's own scripts (ran OUTSIDE the sandbox / NOT run / which one failed), and the policy file (updated / would change under `--frozen-policy` / unchanged).
  - It ends with "Done." or "This install is incomplete."
- **When the whole run stops** (a hard block in the outer sandbox, a watcher failure, the outer time limit, a routing mismatch), the report says why, with the details and what to do. Nothing is pinned.
- **Script output:** the shim copies each package's stdout and stderr, as they come, into a file per package in the run folder. There are two files of at most 64 KiB each, so the newest output is always kept and a script can't fill the disk. It survives the kill switch. Carriage returns keep only the last state of a progress line, and lines are cut at 300 bytes.
- **Nothing from a script can hide or forge report lines:** the text report goes through `report.Clean`, which removes terminal escape sequences, other control characters and Unicode bidi controls. The JSON's output lines are cleaned the same way.
- **Suggestions:** for each program a script couldn't run, the shim records the flag that would allow it (`--exec-own`, `--build-tools`, `--allow-program NAME`, or none). Hosts are suggested only if they're valid grants. A suggestion is a hint: approving is still the user's review.
- **JSON** (`schemaVersion` 1): the same report, with the result, exit code, totals, packages (with permissions, verdict, evidence, suggestion and output), warnings, notes, completeness, root scripts and policy. Lists are never null. It's written atomically (a temporary file, then a rename). The folder is checked before the run starts. A report that can't be written turns a success into exit 2, so CI never reads a stale one.
- **`--script-timeout DUR`:** a Go duration from 1s to 2h. Beyond that, the whole `npm rebuild`'s own 2-hour limit would always come first.

**Exit codes:**

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Blocked: violation, needs approval, routing mismatch, or a policy change under `--frozen-policy` |
| 2 | Environment or usage error: unsupported setup, no or old lockfile, out-of-scope dependency, running as root |
| 3 | Internal error |
| 130, 143 | Interrupted by Ctrl-C (SIGINT) or SIGTERM: 128 + the signal, as shells report it (M27) |

**Interrupts and clean-up, as built in M27:**
- **First signal: stop and clean up.** guardpm catches the first Ctrl-C or SIGTERM instead of dying at once, which would leave its run folder behind. It stops whatever runs:
  - the outer sandbox, killed like the M22 kill switch, which takes every script with it;
  - npm on the host (phase 1, or your own scripts in phase 5). npm runs in its own process group, and the whole group is killed, so the processes your own scripts started go too, not only npm.
  - It then removes its run folder, writes nothing (no pins, no policy change), prints the report ("INTERRUPTED"; `result: "interrupted"` in the JSON), and exits 128 + the signal.
- **Ctrl-C and SIGTERM alike.** A terminal's Ctrl-C reaches the whole foreground process group; SIGTERM from a CI runner or systemd reaches only guardpm. Either way guardpm does the stopping.
- **A second signal** quits at once, and the run folder may stay behind.
- **The run folder:** if it can't be created (the folder is missing, not writable, read-only), or a write to it fails because the disk is full, guardpm stops with exit 2 and says which, and what to do: free space, or point `TMPDIR` at another folder.
- **Under load:** 20 packages' scripts at once (more than npm runs in parallel) keep each package's log entries, socket, decoys and output its own. A stress test checks every package's verdict, attribution and warnings. Fallback design if nesting fails: the broker

If spike M3 shows that bwrap can't run nested on GitHub's `ubuntu-24.04` runner without sudo, the shim doesn't start inner sandboxes itself:
- It asks the **guardpm broker** on the host to start them, over a Unix socket.
- The per-package sandboxes then run **next to** the outer sandbox rather than inside it, and the outer sandbox can block user namespaces entirely.
- **The broker must never trust the command it's sent.** It takes only the install path and lifecycle event from the shim, and then itself:
  - checks the path against the inventory
  - reads the script from that package's `package.json` on disk, or applies npm's implicit `node-gyp rebuild` rule
  - runs only that script
- Everything else (D4–D12) stays the same. Choosing this fallback adds milestones (see milestones.md) but doesn't change the spec's behaviour.

**Spike outcome (M3, 2026-12-07): GO nested.** Nesting worked everywhere a first level of bwrap worked: WSL2, GitHub `ubuntu-22.04`, and GitHub `ubuntu-24.04` with an AppArmor profile for bwrap. Where the first level failed (`ubuntu-24.04` as shipped), the broker wouldn't help, because it needs that same first level. The broker milestones (M13-B/C) are therefore **not needed**, and remain only as a documented fallback.

### D14. Out-of-scope inputs are refused, not ignored

`guardpm ci` and `guardpm install` exit with code 2 and explain why when the project has:
- no lockfile, or a lockfile older than version 2
- npm workspaces
- dependencies from git, remote tarball URLs (as declared in `package.json`), or `file:` folders/`link:` specs (`file:` tarballs are fine; D4)
- `node_modules` that is a symlink, or a project folder under `/mnt`

guardpm also refuses to run as root. The only exception is `guardpm setup` (D18), which requires root and installs nothing but the AppArmor profile.

### D15. Module structure

These are deep modules with small interfaces. Logic is kept pure wherever possible, so it can be tested without Linux sandboxing.

| Module | Responsibility | Pure? |
|---|---|---|
| **lockfile** | Parse the lockfile plus installed `package.json`/`binding.gyp` files into an inventory of scripted packages (D4); read `allowScripts` denials (D16); detect out-of-scope inputs | Yes (plus file reads) |
| **policy** | Load, validate and save the policy file (stable format); apply approves, pins and prunes | Yes (plus file I/O) |
| **decide** | Inventory plus policy → per-package status and effective permissions; outcome after the run → policy changes | Yes |
| **sandbox** | Permissions and paths → bwrap arguments, for the outer and inner sandboxes | Yes |
| **landlock** | Apply the execute and write rules in `__exec` | No (syscalls) |
| **proxy** | Per-package socket listeners, allowlist check, decoy scanning, connection log | No (network) |
| **decoy** | Generate decoy homes and canaries; inotify watcher reporting events by tier | No (fs) |
| **shim** | Identify the package, cross-check it, start the inner sandbox, append to the run log | No |
| **run** | Orchestrate phases 0–6, timeouts, killing everything on a hard block | No |
| **report** | Run results → human text and JSON | Yes |
| **cli** | Parse flags, dispatch commands, map results to exit codes | Mostly |
| **doctor** | Environment checks with how-to-fix messages | No |
| **setup** | Detect the AppArmor user-namespace restriction; install, load or remove the embedded `guardpm-bwrap` profile (D18) | No (root, file and AppArmor I/O) |

### D16. npm's own `allowScripts` (option A: guardpm is the authority, npm's denials are honoured)

npm 11.21.3 has an `allowScripts` field in `package.json`, managed with `npm approve-scripts` / `npm deny-scripts`. Today it only warns. npm's docs say a future release will block unreviewed scripts, and `--strict-allow-scripts` already makes `npm rebuild` fail **before any script reaches the shim** (M1 finding F2). guardpm therefore:

- **Always runs the inner `npm rebuild` with `--dangerously-allow-all-scripts`.** npm's allow/deny gate then never blocks the rebuild. guardpm's policy file decides what each script may do.
- **Honours explicit denials.** Every `allowScripts` entry whose value is `false` names a package the user has decided must never run scripts. guardpm reads these at phase 2, and the shim skips those packages (exit 0, `denied-by-npm-policy`). They're excluded from the completeness check and listed in the report. Denials are matched by package name, which is how `npm deny-scripts` writes them.
- **Ignores allow entries** (`true` or version pins). npm "allowed" means "may run". It doesn't mean "may read my secrets or reach the network", so it grants nothing in guardpm.
- `guardpm approve` doesn't touch `allowScripts`, and `npm approve-scripts` doesn't touch `guardpm.policy.json`.

### D17. Optional dependencies match `npm ci`

M1 showed that a failing script in an **optional** dependency is handled differently:
- `npm ci` removes that package and succeeds.
- `npm rebuild` treats it as fatal.

guardpm keeps `npm ci`'s behaviour:

- When the lockfile marks a package `optional` and its script **exits non-zero on its own**, the shim records `optional-failed` and exits 0 to npm. After phase 3, guardpm removes that package's install folder, and the report lists it.
- When an optional package's script is stopped by guardpm (a hard block from a decoy or canary, a timeout, or a refused identity), it's treated exactly like a non-optional package: **the install fails**. Being optional never softens a security violation.
- An optional package that fails under its current permissions is still reported as "needs approval" or "needs new permissions", so the user can tell "broken on this platform" apart from "wants more access".
- **As built in M15:**
  - **Exit code.** Like `npm ci`, the install still succeeds (exit 0) when only optional packages failed on their own. The failed package is never pinned.
  - **Later scripts.** npm ci stops an optional package's scripts at its first failure. `npm rebuild`, told by the shim that the failure succeeded, would go on, so the shim skips that package's later scripts and records them as `optional-failed` too.
  - **Platform-specific packages.** An optional package npm didn't install on this machine (built for another OS) isn't expected to run, and its pins are kept, because the policy is shared across platforms.

### D18. Hosts that restrict unprivileged user namespaces

Decided 2026-12-07 (M3 decisions U1 and U2, both option A; evidence in [spike-results.md](spike-results.md#m3--ci-run-and-gono-go)).

**The problem.** Ubuntu 23.10+ (including Ubuntu 24.04 desktops and GitHub's `ubuntu-24.04` runner) sets `kernel.apparmor_restrict_unprivileged_userns=1`. An ordinary program can still create a user namespace, but AppArmor removes its capabilities inside it. bwrap then fails at its very first step (`loopback: Failed RTM_NEWADDR: Operation not permitted`), so no sandbox of any depth can start. WSL2, Debian, Fedora and Ubuntu ≤ 23.04 aren't affected.

**U1: the fix is a one-time `sudo guardpm setup`.**
- **Where it acts:** only when AppArmor is enabled and the restriction is `1`. Otherwise it prints "not needed" and changes nothing.
- **What it installs:** the `guardpm-bwrap` profile, embedded in the guardpm binary and identical to the one tested in M3 run 2. It's written to `/etc/apparmor.d/guardpm-bwrap` and loaded with `apparmor_parser -r`.
- **What the profile grants:** only the `userns` permission, and only to the bwrap binary guardpm uses (`/usr/bin/bwrap` as tested). That binary stays otherwise unconfined, exactly as it is today. If bwrap lives at a different path, the profile names that path instead and `setup` says it hasn't been tested there.
- **Before acting**, it prints the profile and the exact commands it will run. Running it again is harmless (idempotent).
- **`--uninstall`** removes and unloads the profile (`apparmor_parser -R`).
- **Without root**, it refuses and shows the `sudo` command. It's the **only** guardpm command that accepts root (D14).
- **It doesn't check its own work as root**, because the restriction doesn't apply to root. It tells the user to run `guardpm doctor` as their normal user afterwards.
- **Trade-off, stated in the README:** with the profile loaded, any local program can use bwrap to create capable user namespaces. That's the normal situation on Debian, Fedora, older Ubuntu and WSL. Turning the restriction off machine-wide with `sysctl` is documented as **not recommended**.

**How the restriction is detected.** Without root, `doctor` and the preflight can't read the list of loaded AppArmor profiles, so they test what matters directly:
- They start a minimal one-level bwrap.
- If it fails and `kernel.apparmor_restrict_unprivileged_userns` is `1`, they report "this host restricts user namespaces; run `sudo guardpm setup` once".
- Every other cause of that failure (a seccomp or container profile, M2 T5; user namespaces disabled) gets its own message.

**On CI:** the README's GitHub Actions example adds `sudo guardpm setup` right after installing bubblewrap. guardpm's own CI does the same for its integration tests on `ubuntu-24.04` (milestone M4/M5b).

**U2: bubblewrap older than 0.8.0 degrades with a warning.**
- Older bwrap (e.g. 0.6.1 on Ubuntu 22.04) lacks `--disable-userns`. The inner sandbox then runs without it (D7).
- `doctor` prints a warning, not a failure, and every report says "inner-sandbox namespace hardening unavailable (bubblewrap < 0.8.0)".
- **What's affected:** containment of secrets, network and files doesn't depend on this flag. Run 2 showed everything else works on 0.6.1. Only a script's ability to create its own namespaces stays open.

---

## Testing Decisions

**What makes a good test here:** it checks external behaviour, meaning what a script *could or couldn't do* and what the user *sees*, not internal function calls. Security properties are always tested by a **real script attempting the forbidden action inside a real sandbox**, never by inspecting bwrap arguments alone.

**Seams, highest first:**
1. **The CLI against fixture projects (primary seam).** Each test project is a folder with a `package.json`, a lockfile and **local `file:` tarball dependencies** built from fixture sources. No registry or internet is needed. The test runs the real `guardpm` binary and checks the exit code, the JSON report, the policy file, and side-effect markers.
2. **Pure module tests** for `lockfile`, `policy`, `decide`, `sandbox` (argument building) and `report`. These are table-driven, with golden files for report text and policy formatting.
3. **Sandbox property tests:** run the inner sandbox directly, without npm, around probe scripts that try each forbidden action. This catches regressions in the sandbox itself independently of npm.

**Fixture packages** (in the repo, reused by the benchmarks):
- Benign: `no-script`, `writes-own-dir`, `reads-own-deps`, `native-addon` (binding.gyp only), `native-addon-with-postinstall` (binding.gyp plus a postinstall, so the implicit `node-gyp rebuild` still applies), `downloads-binary` (needs one host, served by a local test server), `needs-env`, `slow-script`, `optional-fails` (installed as an optional dependency, script exits 1), `runs-own-script` (`"install": "./install.sh"`, which needs `execOwnFiles`), `devnull-redirects` (every command redirected to `/dev/null`).
- Project setups: a root project with its own lifecycle scripts, and a project whose `allowScripts` denies one scripted dependency.
- Hostile probes: `reads-aws-decoy`, `reads-npmrc`, `exfil-http-canary`, `contacts-unlisted-host`, `execs-curl`, `writes-outside-own-dir`, `reads-real-home`, `reads-mnt`, `forks-background`, `exceeds-timeout`.
- Upgrade pairs: `pkg@1.0.0` benign and `pkg@1.0.1` with new behaviour.

**Test categories and where they run:**

| Category | Go build tag | Runs on |
|---|---|---|
| Unit (pure modules) | none | Anywhere, including Windows |
| Integration (needs Linux, bwrap, Landlock) | `integration` | WSL and GitHub `ubuntu-24.04` |

CI runs both on every push. The test-only local HTTP server (the fake download host and exfiltration sink) is part of the test helpers and listens on loopback only.

**Prior art:** none in the repo yet, since this is a new codebase. Use Go's standard `testing` package with table-driven tests and `testdata/` golden files. No test framework.

---

## Out of Scope (MVP)

- **pip/PyPI.** That's a separate, later spec. Its threats differ: sdist builds and `.pth` files.
- yarn, pnpm and bun. npm workspaces. Git and remote-tarball dependencies.
- Native Windows or macOS sandboxing. WSL2 is the Windows story.
- **Import-time and runtime protection.** Code that runs when your app `require()`s a package isn't sandboxed. guardpm protects the *install* only.
- Seccomp hardening of either sandbox (first post-MVP milestone). M2 already verified a starting filter that keeps nesting working: ptrace, process_vm_*, keyctl, add_key/request_key, bpf, perf_event_open, userfaultfd, io_uring_*, kexec_*, module loading, iopl/ioperm, swap, reboot, acct and clock setting all return `EPERM`. Namespace syscalls can't be blocked on the outer sandbox (that breaks the inner one), and don't need to be, because the inner sandbox's `--disable-userns` already blocks them for scripts.
- TLS interception, and an "any host" network permission.
- Automatically suggesting policies by tracing syscalls (strace/eBPF).
- Package reputation scoring and vulnerability databases.
- Only re-running new packages' scripts in `guardpm install` (an optimisation).
- Distribution: release binaries, Homebrew/apt packages, a GitHub Action.

## Further Notes

**Known limitations, to be stated in the README:**
1. A package granted a host can send data *to that host*, and over HTTPS guardpm can't see what it sends.
2. The outer sandbox has the union of all grants (D3).
3. The completeness check catches accidental routing failures, not deliberate ones (D11).
4. `node -e` and anything else `node` can do in JavaScript is allowed. Program restrictions stop *new binaries*, not JavaScript. Containment comes from the filesystem view, network and environment rules.
5. Malicious code planted in a package's own files runs later, when your app imports it. That's out of scope.
6. Decoys can be told apart from real credentials by a clever enough attacker. The goal isn't to fool them, but to make sure real secrets are never reachable.

**Security posture: fail closed everywhere.** guardpm never falls back to unsandboxed execution. A missing bwrap, missing Landlock, a failed namespace setup (including an Ubuntu host where `guardpm setup` hasn't been run), an unknown package or a socket error all stop the install with code 2 or 1. guardpm never asks for or uses root privileges, except in the explicit one-time `guardpm setup`.

**Post-MVP order (provisional):** seccomp hardening → the broker (if it isn't already needed) → pip spec → only-new-packages optimisation for `install` → policy suggestions from tracing → a published GitHub Action.
