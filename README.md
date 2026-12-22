<p align="center">
  <img src="docs/assets/logo.svg" alt="guardpm logo: a package held inside a shield" width="140">
</p>

<h1 align="center">guardpm</h1>

guardpm runs the install scripts of your npm dependencies, each in its own
sandbox. A `postinstall` that tries to read your SSH keys finds fake ones,
can't reach the network unless you've allowed it a host, and can write only
inside its own package folder. When a script tries something it isn't
allowed, the install fails and the report says what it tried; touching
credentials stops everything at once.

You use it in place of `npm ci` (and `npm install <pkg>`) on Linux, for
projects with a `package-lock.json` (see [what it supports](#known-limitations)).
A policy file you commit, `guardpm.policy.json`, records which packages may
do what.

> **Status: early.** guardpm is tested on Ubuntu 22.04 and 24.04 (and
> WSL2), with Node 26 and npm 11, and was
> [run against popular npm packages](#tested-on-popular-npm-packages): 45 of
> the 49 with install scripts that run on Linux work fully. It hasn't had an
> outside security review. Read [what it doesn't protect](#what-guardpm-doesnt-protect) and
> the [known limitations](#known-limitations) before relying on it.

- [What guardpm protects](#what-guardpm-protects)
- [What guardpm doesn't protect](#what-guardpm-doesnt-protect)
- [How it compares to `npm install` and `--ignore-scripts`](#how-it-compares-to-npm-install-and---ignore-scripts)
- [Requirements](#requirements)
- [Install](#install)
- [Quick start](#quick-start)
- [Tested on popular npm packages](#tested-on-popular-npm-packages)
- [Tested against 18 attacks](#tested-against-18-attacks)
- [Approving packages](#approving-packages)
- [The policy file](#the-policy-file)
- [Commands, flags and exit codes](#commands-flags-and-exit-codes)
- [Using guardpm in CI (GitHub Actions)](#using-guardpm-in-ci-github-actions)
- [Ubuntu 23.10, 24.04 and newer](#ubuntu-2310-2404-and-newer)
- [Troubleshooting](#troubleshooting)
- [Known limitations](#known-limitations)
- [Examples to try](#examples-to-try)

## What guardpm protects

During `guardpm ci` and `guardpm install`, every dependency's install
scripts (`preinstall`, `install`, `postinstall`, and npm's implicit
`node-gyp rebuild`) run in a sandbox of their own:

- **No real secrets.** The script gets a fresh home folder with **decoy**
  credentials (AWS, SSH, GitHub, gcloud, Docker, git, npm), decoy tokens in
  its environment, and none of your real environment variables unless you
  grant one by name. Your real home folder, `/mnt` and your project's
  source files aren't visible at all.
- **No writes outside its own folder.** The project's `node_modules` is
  read-only, except the package's own folder, and the script has a private
  `/tmp`. Writes anywhere else fail.
- **No network, unless you allow a host.** Scripts reach the network only
  through guardpm's proxy, which allows exactly the hostnames you've
  granted that package, and nothing else: no wildcards, no IP addresses.
- **Only expected programs.** A script can run `node`, `sh` and a list of
  everyday tools. Compilers, network tools such as `curl`, other shells and
  interpreters don't run unless granted (and some never do).
- **A time limit, and nothing left behind.** Each script is stopped after
  10 minutes by default, with every process it started.

On top of that:

- **Credential theft stops the whole install.** Reading a decoy
  credential, or sending a decoy token where guardpm can see it (in a
  hostname, or over plain HTTP), kills every script at once and fails the
  install (exit 1). The decoys contain nothing real.
- **New packages get nothing.** A package guardpm hasn't seen before runs
  with no permissions. If it passes, it's pinned automatically. If it needs
  something, it's blocked, and the report says what it tried and the exact
  `guardpm approve` that would allow it.
- **Upgrades don't get more than you approved.** A new version of an
  approved package runs with the old version's permissions. If it now
  tries something more (say, a new host), it's blocked as "needs new
  permissions".
- **It fails closed.** If the sandbox can't be set up, nothing runs:
  guardpm never falls back to running scripts unsandboxed.

## What guardpm doesn't protect

- **Code that runs when your app uses a package.** guardpm protects the
  *install*. Whatever a package does when you `require()` it, in your
  tests or in production, isn't sandboxed.
- **Your project's own scripts.** Your `package.json`'s own `preinstall`,
  `postinstall`, `prepare` and so on run on your machine, **outside** the
  sandbox, with your full access, as `npm ci` would run them. guardpm runs
  them only after every dependency has passed, and says so in the report.
- **Anything an allowed host receives.** Once you allow a package a host,
  it can send that host whatever it can read inside its sandbox. Over HTTPS
  guardpm can't see what it sends.
- **Malicious behaviour that stays within its grants.** guardpm stops what
  a package isn't allowed to do. A package (or a hijacked update of one)
  that does harm only with what it's already allowed passes.

The [known limitations](#known-limitations) list the rest, precisely.

## How it compares to `npm install` and `--ignore-scripts`

`--ignore-scripts` is simple and safe: no install script runs, so none can
do harm. The cost is that packages needing their script end up broken,
often without an error until you use them. guardpm runs the scripts, but
contains them.

| | `npm install` | `npm install --ignore-scripts` | guardpm |
|---|---|---|---|
| Install scripts | Run with your full access | Don't run | Run, each in a sandbox |
| Your credentials and files | Readable | Safe from install scripts | Not visible: scripts get decoys |
| Network for scripts | Open | None: nothing runs | Only the hosts you approve |
| Packages that need their script | Work | Broken until you run it yourself | Work, some after an approval |
| A script that steals credentials | Succeeds | Never runs, and you aren't told | Blocked and reported |
| A new version that wants more | Gets it | Never runs | Blocked until you approve it |
| Setup | None | None | Linux, bubblewrap, and a policy file |

**The same package, three ways.** The
[fake credential thief](#watch-it-stop-a-credential-thief), installed with
npm 11.21.3 and a made-up credentials file:

| Command | What happened |
|---|---|
| `npm install` | The script read the credentials, and the install succeeded. npm printed a notice that the package has an unreviewed install script, after running it. |
| `npm install --ignore-scripts` | The script didn't run, and the install succeeded. |
| `guardpm install` | The script got a decoy file, and the install failed with a `VIOLATION`. |

**What `--ignore-scripts` leaves broken,** from the same test:

| Package | After `--ignore-scripts` |
|---|---|
| `sqlite3`, `cpu-features` | Fail to load: their native code is missing |
| `ffmpeg-static` | Loads, but there's no `ffmpeg` program |
| `@prisma/engines` | Loads, but its engine wasn't downloaded |
| `bcrypt`, `esbuild` | Work: they ship prebuilt files |

All of these work with guardpm.

**When `--ignore-scripts` is the better choice:** if nothing you use needs
an install script, or you're on macOS or Windows, it's simpler and exposes
less. You can also run just the scripts you trust with
`npm rebuild <package>`, but those then run with your full access. Neither
option protects you from a package's code once your app imports it.

## Requirements

- **Linux.** Ubuntu 22.04 and 24.04 and WSL2 (Ubuntu 24.04) are tested;
  other distributions with the pieces below should work. Not macOS or
  native Windows; on Windows, use WSL2 and keep your project inside the
  Linux filesystem (not under `/mnt/c`).
- **bubblewrap** (`bwrap`) 0.8.0 or newer. 0.6.1 (Ubuntu 22.04) works with
  one hardening missing; `guardpm doctor` says so.
- **Landlock** in the kernel (Linux 5.13+; 5.19+ for its write rules).
- **Node.js 26 and npm 11** are what guardpm is verified with. npm 7 to 10
  and newer majors are accepted with a warning, but unverified; older npm
  is refused.
- **On Ubuntu 23.10 and newer** (including 24.04), a one-time
  `sudo guardpm setup`: see [below](#ubuntu-2310-2404-and-newer).
- **x86-64** for the release binary. On other architectures build from
  source; those aren't tested.

## Install

**1. Install guardpm.** The script downloads the latest
[release](https://github.com/yashraghav25/guardpm/releases) binary, checks
its SHA-256, and puts it in `/usr/local/bin` (it asks for sudo if it needs
to). It's short; read it first:

```sh
curl -fsSLO https://raw.githubusercontent.com/yashraghav25/guardpm/main/install.sh
less install.sh
sh install.sh
```

`GUARDPM_VERSION=v0.1.0` picks a release, and `GUARDPM_BIN_DIR=~/bin`
another folder. Each binary also has a signed attestation of the workflow
run that built it:
`gh attestation verify "$(command -v guardpm)" -R yashraghav25/guardpm`
(needs `gh` 2.49 or newer; Ubuntu 24.04 ships an older one).

**2. Install bubblewrap, and set up Ubuntu 23.10+:**

```sh
sudo apt install bubblewrap      # or your distribution's package
sudo guardpm setup               # Ubuntu 23.10+ only; prints "Not needed" elsewhere
```

**3. Check the machine.** `doctor` says how to fix whatever is missing:

```sh
guardpm doctor
```

guardpm refuses to run as root; only `guardpm setup` needs sudo.

<details>
<summary>Build from source instead (needs Go 1.27)</summary>

```sh
git clone https://github.com/yashraghav25/guardpm
cd guardpm
make build                                   # writes bin/guardpm
sudo install -m 0755 bin/guardpm /usr/local/bin/guardpm
```

</details>

## Quick start

In your project's folder (it needs a `package-lock.json`, version 2 or 3):

```sh
guardpm ci
```

It installs like `npm ci`: npm fetches the packages with **no** package
code running, then each install script runs in its sandbox. At the end
comes the report. On a first run, without a policy file, it looks like
this:

```
guardpm ci report
-----------------
2 packages installed, 2 with install scripts: 0 approved, 0 changed, 2 new.
Result: INCOMPLETE (exit 1). 1 package needs your attention: see "What to do".

Install scripts, each run in its own sandbox:
  PACKAGE               STATUS  PERMISSIONS  RESULT                   TIME
  fetch-prebuilt@2.1.0  new     none         FAILED → needs approval  0.1s
  tiny-build@1.0.0      new     none         passed → pinned          0.1s

What to do:

  fetch-prebuilt@2.1.0 (new): its install scripts failed with no permissions.
    It tried to contact downloads.example.com.
    If you trust it and it needs that, approve it:
      guardpm approve fetch-prebuilt --net downloads.example.com
    Its last 2 lines of output:
      | > postinstall: node fetch.js
      | downloaded 403

  Once you've decided, run `guardpm ci` again.

Completeness check: passed. 2 install scripts of 2 packages went through guardpm's shim.
guardpm.policy.json updated: pinned tiny-build@1.0.0. Review and commit it.

This install is incomplete.
```

`tiny-build` needed nothing, so it was pinned. `fetch-prebuilt` wanted a
host (the "403" is guardpm's proxy refusing it), so it waits for your
decision.

To add a package, use `guardpm install` instead of `npm install`:

```sh
guardpm install left-pad@1.3.0
```

npm adds it with its scripts turned off, then every install script runs as
in `guardpm ci`.

## Tested on popular npm packages

In December 2026 guardpm was run against two sets of packages, each
installed alone into a fresh project with an empty policy. Whenever the
report suggested an approval, exactly that approval was applied and
guardpm run again.

| | Packages | Result |
|---|---|---|
| **The 100 most-downloaded npm packages** | 98 have no install scripts | Installed as usual, about 0.1 s slower than npm |
| | 2 have them (`esbuild`, `pnpm`) | `pnpm` works as is, `esbuild` with one approval |
| **50 popular packages with install scripts** | **31** | **Work with no approval** |
| | **14** | **Work once you approve what the report suggests** (9 after one round, 5 after two) |
| | 1 | `puppeteer` installs, but without its browser: see below |
| | 3 | Don't work: see below |
| | 1 | `fsevents` is macOS-only, so there was nothing to test |

The second set exists because install scripts are rare: only 7 of the 1,597
most-downloaded packages have one. Its 50 were picked by hand from
well-known packages and ranked by downloads, so it isn't a strict "top 50".

**Does an approved package really work?** Each package was also installed
with plain `npm ci`, then imported from both installs. All 45 that could be
compared behaved the same.

**False alarms:** none of the 148 packages installed set off a decoy or canary hard
block, and guardpm never crashed.

**Speed:** `guardpm ci` took about 0.1 s longer than
`npm ci --ignore-scripts` when there was nothing to run, and about 0.5 s
longer with one short install script.

### Packages that need an approval

| Package | Approve with | Why |
|---|---|---|
| `esbuild` | `--exec-deps` | Runs the binary from its platform package |
| `@bufbuild/buf` | `--exec-deps` | Same |
| `@prisma/engines` | `--net binaries.prisma.sh` | Downloads its engine |
| `onnxruntime-node` | `--net api.nuget.org` | Downloads GPU libraries |
| `mongodb-memory-server` | `--net fastdl.mongodb.org` | Downloads MongoDB |
| `@openapitools/openapi-generator-cli` | `--net opencollective.com` | Only shows a donation banner |
| `ffmpeg-static`, `sqlite3` | `--net github.com`, then `--net release-assets.githubusercontent.com` | Download a prebuilt binary |
| `canvas`, `keytar`, `kerberos` | The same two, and `--build-tools` | Download a prebuilt binary, or compile |
| `cpu-features`, `node-pty`, `re2` | `--build-tools` | Compile native code |

`ssh2` works without an approval, but installs without its optional
`cpu-features` addon until you approve that.

### Packages that don't work

| Package | Why | What to do |
|---|---|---|
| `cypress`, `@playwright/browser-chromium` | They download a browser into `~/.cache`. Scripts only get a read-only decoy home. | Set `"allowScripts": {"cypress": false}` in `package.json`, and run `npx cypress install` (or `npx playwright install`) yourself, outside the sandbox. |
| `puppeteer` | Installs, but without Chrome, for the same reason. guardpm warns about it. | `npx puppeteer browsers install` |
| `bun` | Its script moves a binary out of another package's folder, which guardpm never allows. | Install bun another way. |

### What this run changed

It found real problems. Before it, 19 of the 50 stayed blocked, most with no
approval that could have helped, and two passed but were quietly broken:
Prisma got an engine for the wrong OpenSSL version, and puppeteer had no
browser. The fixes: tools like `node-gyp-build` and `prebuild-install` run
without a grant, `--exec-deps` is new, and the report now explains failures
it used to leave unexplained.

**Limits of this test:** one machine (WSL2, Ubuntu 24.04, x86-64, Node 26,
npm 11), one version of each package, installed on its own rather than in a
real project. "Works" means it installs and imports, not that its own tests
pass. The raw data is in
[bench/compat/results.json](bench/compat/results.json). To repeat it on
Linux:

```sh
make build
node bench/compat/run.mjs bin/guardpm /tmp/guardpm-compat
node bench/compat/summary.mjs
```

## Tested against 18 attacks

Each attack is a package written for this test, modelled on a real incident
or technique. It was installed with plain npm and with guardpm, on a machine
set up with made-up credentials, and could only send what it stole to a
server on the same machine. No real malware was used. npm ran every install
script, as npm 11 does by default.

| | npm | guardpm |
|---|---|---|
| Attacks that got what they wanted | **18 of 18** | **0 of 18** |
| Real (made-up) secrets that got out | Yes | **None** |
| Attacks the user is told about | None as attacks | **15 of 18** (10 fail the install, 5 warn) |

**A script can't keep quiet about what it was refused.** The kernel tells
guardpm about every program a script starts and every file it opens to
write, so hiding the error doesn't help. In the first run of this test,
before guardpm did that, only 10 were reported.

**Three still go unmentioned:** one only checked whether a folder exists, one
used HTTPS to a host you approved, and one did nothing because it found
nothing worth stealing. And a warning is only useful if you read it: those
five installs still pass, and the package is still pinned.

| Attack | Modelled on | With guardpm |
|---|---|---|
| Reads AWS keys and sends them | Classic credential stealer | 🛑 Stopped at once, reported as a violation |
| Sweeps tokens, `.env` and the home folder | Shai-Hulud | 🛑 Stopped at once, reported as a violation |
| Runs AI command-line tools, hunts for wallets | Nx "s1ngularity" | 🛑 Stopped, install failed |
| `curl … \| sh` | Script dropper | 🔶 Had no effect. The install passes with a warning |
| Downloads a program and runs it | Binary dropper | 🛑 Stopped, install failed |
| The same, from a host you approved | Binary dropper | 🔶 Had no effect. The install passes with a warning |
| Adds itself to shell startup files and git hooks | Persistence | 🔶 Had no effect. The install passes with a warning |
| Rewrites another package and your CI workflow | Tree tampering | 🔶 Had no effect. The install passes with a warning |
| Reaches the Windows drive from WSL | WSL bridge | 🔇 Had no effect, but the report doesn't mention it |
| A clean package turns bad in an update | Upgrade hijack | 🛑 Stopped, install failed |
| The same, when it already has an approved host | Upgrade hijack | 🛑 Stopped, install failed |
| Sends tokens to an approved host over HTTPS | Abuse of an allowed host | ⚠️ Not noticed. Only decoy tokens were sent |
| The same over plain HTTP | Abuse of an allowed host | 🛑 Stopped at once, reported as a violation |
| Hides a token in DNS lookups and hostnames | DNS exfiltration | 🛑 Stopped at once, reported as a violation |
| Leaves a background process that strikes later | Delayed payload | 🔶 Had no effect. The install passes with a warning |
| Waits out the time limit, then strikes | Time bomb | 🛑 Stopped, install failed |
| Stays quiet when it suspects a sandbox | Sandbox-aware malware | ⚠️ Not noticed. It found nothing real and did nothing |
| Hides the theft in `binding.gyp` | Malicious native build | 🛑 Stopped at once, reported as a violation |

An update, an approved host or a compiler grant doesn't open the door: the
attacks that needed one were given it.

**Two extra checks, on guardpm itself:**

- **Attacking guardpm from inside a sandbox.** The script couldn't see or
  change its run folder, logs, other packages' sockets, or npm's processes.
  Its attempts to write to guardpm's files were reported.
- **Risky kernel calls.** `ptrace`, `keyctl` and `io_uring` still work inside
  the sandbox; `bpf`, `userfaultfd`, `mount` and new namespaces don't. A
  seccomp filter to close the rest is planned.

**Limits of this test:** the attacks were written by guardpm's author, not
by an independent attacker, and ran on one machine (WSL2, Ubuntu 24.04, npm
11). Stopping these 18 doesn't mean stopping every attack. The code is in
[bench/attacks](bench/attacks), and it repeats in under a minute on Linux
(it needs `gcc` and `openssl`):

```sh
make build
node bench/attacks/run.mjs bin/guardpm /tmp/guardpm-attacks
```

## Approving packages

Each package with install scripts has a **status** in each run:

| Status | Meaning | Runs with | If it passes | If it fails or trips a rule |
|---|---|---|---|---|
| **new** | Not in the policy | Nothing | Pinned automatically | Blocked: "needs approval" |
| **approved** | This exact version is pinned | Its permissions | OK | Blocked |
| **changed** | A new version of an approved package | The old version's permissions | Re-pinned automatically, flagged as changed | Blocked: "needs new permissions" |

"Pinned" means the version and its lockfile integrity hash are recorded in
`guardpm.policy.json`. A run never grants a permission by itself: only
`guardpm approve` does.

When a package needs something, the report suggests the grant. Review what
the package does first, then:

```sh
guardpm approve fetch-prebuilt --net downloads.example.com --note "downloads its prebuilt binary"
guardpm ci
```

`approve` runs nothing: it records the grant and pins the installed
versions. The next `guardpm ci` shows whether it was enough. Commit
`guardpm.policy.json` like any other reviewed change.

The grants:

| Flag | Allows |
|---|---|
| `--net HOST` | HTTP(S) connections to exactly this hostname (repeatable). No wildcards, no IP addresses. |
| `--build-tools` | Compilers and build tools (`cc`, `make`, `python3`, …), for native addons. |
| `--exec-own` | Running files from the package's own folder (an `install.sh`, a downloaded binary). |
| `--exec-deps` | Running programs shipped by the package's own dependencies (esbuild's platform binary, say). |
| `--env NAME` | Passing your environment variable `NAME` to its scripts (repeatable). |
| `--allow-program NAME` | A system program beyond the default list, by name (repeatable). Network tools, shells, interpreters and privilege tools are refused. |
| `--note TEXT` | A note for reviewers, kept in the policy. |

A package may need a second round: once it reaches a host, it may be
redirected to another (`github.com` downloads come from
`release-assets.githubusercontent.com`). Run `guardpm ci` again and the
report suggests the next grant.

Running `approve` again adds to a package's grants. To take a grant away,
edit `guardpm.policy.json`; the diff shows it. Granting both `--exec-own`
and `--net` lets a package download a program and run it, so guardpm warns
about that combination.

## The policy file

`guardpm.policy.json` sits next to your `package.json` and is meant to be
committed. guardpm writes it with sorted keys and a stable layout, so diffs
stay small:

```json
{
  "packages": {
    "fetch-prebuilt": {
      "note": "downloads its prebuilt binary",
      "permissions": {
        "buildTools": false,
        "env": [],
        "execDependencies": false,
        "execOwnFiles": false,
        "network": [
          "downloads.example.com"
        ],
        "programs": []
      },
      "pins": [
        {
          "integrity": "sha512-LE2uovZGEZF5…",
          "version": "2.1.0"
        }
      ]
    }
  },
  "schemaVersion": 1
}
```

| Field | Meaning |
|---|---|
| `schemaVersion` | `1` |
| `packages.<name>` | One entry per package name with install scripts. |
| `.pins` | The approved `{version, integrity}` pairs. The integrity is copied from the lockfile. Pins of versions no longer installed are removed automatically. |
| `.permissions.network` | Allowed hostnames. Empty: no network. |
| `.permissions.buildTools` | Whether compilers and build tools may run. |
| `.permissions.env` | Your environment variables passed to its scripts, by name. |
| `.permissions.execOwnFiles` | Whether files in its own folder may be run. |
| `.permissions.execDependencies` | Whether programs in its dependencies' folders may be run. |
| `.permissions.programs` | Extra system programs, by name. |
| `.note` | Free text from whoever approved it. |

Permissions belong to the package **name**, not a version: that's how a new
version runs with the old version's permissions.

guardpm also honours npm's own `allowScripts` in `package.json`: a package
it sets to `false` is skipped, and the report lists it.

## Commands, flags and exit codes

| Command | What it does |
|---|---|
| `guardpm ci` | Clean install from the lockfile, every install script in its own sandbox. |
| `guardpm install <pkg>…` | Adds packages (`npm install --ignore-scripts`), then the same as `ci`. Takes registry packages and local tarballs only; npm options are refused. |
| `guardpm approve <name> [grants]` | Grants permissions and pins the installed versions (see above). |
| `guardpm doctor` | Checks the machine, with a fix for each problem. |
| `sudo guardpm setup [--uninstall]` | Ubuntu 23.10+: installs (or removes) the AppArmor profile bubblewrap needs. |
| `guardpm version` | Prints the version. |

`ci` and `install` take:

| Flag | Meaning |
|---|---|
| `--frozen-policy` | Any change the run would make to `guardpm.policy.json` fails the install instead, and the file is left alone. For CI. |
| `--json FILE` | Also writes the report as JSON (`"schemaVersion": 1`), whatever the outcome. |
| `--script-timeout DUR` | Each script's time limit, from `1s` to `2h` (default `10m`). |
| `--plan` | `ci` only: shows what would run, with which permissions, and runs nothing. |

Exit codes:

| Code | Meaning |
|---|---|
| 0 | Everything passed. |
| 1 | Something needs your attention: a package needs approval or new permissions, a violation, a failed script, or a policy change under `--frozen-policy`. The report says what. |
| 2 | guardpm couldn't do its job: the machine, the project or npm. The message says why. |
| 3 | A bug in guardpm. Please report it. |
| 130, 143 | Interrupted by Ctrl-C or SIGTERM. Everything guardpm started was stopped and nothing was pinned. |

## Using guardpm in CI (GitHub Actions)

In CI, run `guardpm ci --frozen-policy`. The policy is decided on
developers' machines and committed. CI only checks that what's installed
matches it, and fails on anything new: a new package, a changed version, a
package that needs more. To fix such a failure, run `guardpm ci` locally,
review the report, and commit `guardpm.policy.json`.

```yaml
name: install

on: [push, pull_request]

permissions:
  contents: read

jobs:
  install:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false

      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0
        with:
          node-version: 26

      # Installs bubblewrap and guardpm, and runs `guardpm setup` and `doctor`.
      - uses: yashraghav25/guardpm@v0.1.0

      - name: Install dependencies
        run: guardpm ci --frozen-policy --json guardpm-report.json
```

Notes:

- **Pin what you install.** Tags can be moved: for a fixed version, use the
  action by commit, with `version: v0.1.0` under `with:` so it still knows
  which release to install.
- **The JSON report** (`guardpm-report.json`) is written whatever the
  outcome, so a later step can upload it as an artifact or read it.
- **Don't give the install step secrets.** guardpm keeps your environment
  away from dependency scripts, but your own project's scripts run outside
  the sandbox with whatever the step has.
- **`ubuntu-22.04`** doesn't need `guardpm setup` (it prints "Not needed").
  Its bubblewrap is 0.6.1, so `doctor` warns that one hardening is missing.
- **Containers.** guardpm needs user namespaces. Docker's default seccomp
  profile blocks them, so run guardpm on the runner VM, not inside a
  container job.

## Ubuntu 23.10, 24.04 and newer

**Why `sudo guardpm setup` is needed.** Since 23.10, Ubuntu sets
`kernel.apparmor_restrict_unprivileged_userns=1`. A program may still
create a user namespace, but AppArmor takes its capabilities away inside
it. bubblewrap needs those capabilities to build a sandbox, so it fails at
its first step (`loopback: Failed RTM_NEWADDR: Operation not permitted`).
Without a sandbox guardpm runs nothing. GitHub's `ubuntu-24.04` runner is
affected too.

**What `setup` installs.** Ubuntu's documented way to let one program
through: an AppArmor profile for that program. guardpm's profile is
embedded in the binary. `setup` writes it to
`/etc/apparmor.d/guardpm-bwrap` and loads it with `apparmor_parser -r`. It
prints the profile and the commands first:

```
abi <abi/4.0>,
include <tunables/global>

profile guardpm-bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,

  include if exists <local/guardpm-bwrap>
}
```

It grants exactly one thing: **`/usr/bin/bwrap` may create user
namespaces** (`userns`). bubblewrap otherwise stays unconfined, as it was.
If your bubblewrap is somewhere else, the profile names that path instead,
and `setup` says that path hasn't been tested. On a host without the
restriction, `setup` prints "Not needed" and changes nothing. Running it twice is harmless. As root, it can't check its own
work, so run `guardpm doctor` as yourself afterwards.

**The trade-off.** With the profile loaded, any program on the machine can
use bubblewrap to create user namespaces with capabilities, not only
guardpm. That's how Debian, Fedora, Ubuntu 23.04 and older, and WSL2 work
by default. The restriction exists because user namespaces have been a
route to kernel exploits; the profile reopens that route through bwrap.

**Undoing it:**

```sh
sudo guardpm setup --uninstall
```

removes the file and unloads the profile.

**Why not just turn the restriction off?**
`sysctl kernel.apparmor_restrict_unprivileged_userns=0` would also make
guardpm work. It's not recommended: it reopens user namespaces to *every*
program on the machine, not only bubblewrap.

## Troubleshooting

Start with `guardpm doctor`. Every failed check says what's wrong and how
to fix it:

| Check | Message | Fix |
|---|---|---|
| Platform | `… is not supported` | guardpm runs on Linux only. On Windows, use WSL2. |
| Running as | `root` | Run guardpm as your normal user. Only `guardpm setup` needs sudo. |
| Project folder | `… is under /mnt` | On WSL2, move the project into the Linux filesystem (e.g. `~/projects`). |
| bubblewrap | `not installed` | `sudo apt install bubblewrap` (0.8.0 or newer). |
| User namespaces | `kernel.apparmor_restrict_unprivileged_userns=1` | Ubuntu 23.10+: `sudo guardpm setup` once ([why](#ubuntu-2310-2404-and-newer)). |
| User namespaces | `user.max_user_namespaces=0` or `kernel.unprivileged_userns_clone=0` | User namespaces are disabled: the message gives the `sysctl` that enables them. |
| User namespaces | `running inside a container …` or `a seccomp filter …` | Run guardpm on the host or a CI virtual machine, not in a container whose seccomp profile blocks namespaces (Docker's default does). |
| Nested sandbox | `one sandbox works, but a sandbox inside it doesn't` | Not seen on tested systems: please report it with the full `doctor` output. |
| Inner hardening | `unavailable with bubblewrap 0.6.1` (warning) | Upgrade bubblewrap to 0.8.0+. Until then, scripts can create namespaces of their own; everything else still applies. |
| Landlock | `not available` | A newer kernel, or add `landlock` to the kernel's `lsm=` boot parameter. |
| Landlock | `ABI 1` (warning) | A kernel before 5.19: programs are still restricted, but only the sandbox's read-only mounts limit writes. A newer kernel adds the second layer. |
| Node.js / npm | `… on the Windows drive` | On WSL2, install Node.js inside Linux and set `appendWindowsPath = false` under `[interop]` in `/etc/wsl.conf`. |
| npm | `npm 6…` | Upgrade npm: guardpm needs lockfile version 2, which npm 7+ writes. |
| npm | another major than 11 (warning) | guardpm's assumptions about npm were verified with npm 11. |
| Node headers | `not found` (warning) | Install Node.js from the official tarball (it includes headers), or grant packages that build native code `--net nodejs.org`. |

Other messages:

- **`npm warn Unknown env config "nodedir"`** during the script phase is
  harmless. guardpm points npm at your local Node headers so native addons
  build without the network, and npm 11 warns about the variable.
- **`no package-lock.json`** or a lockfile older than version 2: create one
  without running anything, with `npm install --package-lock-only --ignore-scripts`.
- **"workspaces", "comes from git", a URL or a folder dependency**: these
  aren't supported yet (see the limitations), and guardpm refuses the
  project rather than run them unchecked.
- **`the run folder's path is too long for a Unix socket`**: guardpm keeps
  its per-run sockets under `TMPDIR`. Point `TMPDIR` at a shorter folder,
  such as `/tmp`.
- **`the disk holding … is full`** or **`guardpm makes a private folder for
  each run under …, and couldn't`**: free space there, or point `TMPDIR` at
  another folder you can write to.
- **"script routing mismatch"**: npm ran an install script without
  guardpm's shim, or the run log can't be trusted. The install fails rather
  than guess. Check npm's version with `guardpm doctor` and run again.
- **CI fails with `--frozen-policy` but passes locally**: the run would
  change `guardpm.policy.json` (a new or changed package). Run `guardpm ci`
  locally and commit the policy file.

## Known limitations

These are true of the current version. Most follow from where guardpm
draws its line: it protects the install, and contains what it can't
inspect.

**What scripts can still do**

1. **An allowed host can receive anything.** A package granted a host can
   send that host whatever it can read in its sandbox, and over HTTPS
   guardpm can't see what it sends (there's no TLS interception). Decoy
   tokens are caught only where guardpm can read them: in hostnames, and in
   plain-HTTP request lines, headers and bodies. They're caught only
   verbatim: not encoded, compressed, or split across requests.
2. **An update that stays within its grants passes.** Permissions belong to
   the package name, so a new version of an approved package runs with the
   old grants, including its hosts. If it passes, it's re-pinned
   automatically (flagged "changed" in the report). With
   `--frozen-policy` in CI, that re-pin needs a reviewed commit of the
   policy file; without it, nothing stops it.
3. **JavaScript is JavaScript.** Program restrictions stop scripts from
   running *new binaries*, not from doing anything `node` can do. What a
   script can reach comes from the filesystem view, the network proxy and
   the environment rules, not from which programs it may run.
4. **The outer sandbox has every grant combined.** npm itself runs in an
   outer sandbox that may reach every host any package was granted. A
   script that got around guardpm's per-package sandbox would get that
   combination: bounded, with no secrets, but broader than its own grants.
5. **The completeness check catches accidents, not attacks.** guardpm
   checks afterwards that every expected script went through its sandbox.
   That catches npm changing how it runs scripts; a script that escaped
   could forge the log it's checked against.

**What isn't covered at all**

6. **Code that runs later.** A package can hide code in its own files that
   runs when your app imports it. guardpm protects the install only.
7. **Your project's own scripts** run outside the sandbox, with your full
   access, as with `npm ci` (they see `npm_command=run`, not `ci`).
8. **Only npm, and only some projects.** No yarn, pnpm or bun; no npm
   workspaces; no git, remote-URL or local-folder dependencies (local
   tarballs are fine); `package-lock.json` version 2 or 3 only. guardpm
   refuses such projects rather than run them unchecked.
   Packages whose scripts download into your home folder, or change another
   package's files, [don't work](#packages-that-dont-work).
9. **Linux only.** macOS and native Windows aren't supported; WSL2 is.

**How detection works, and where it stops**

10. **Decoys can be recognised.** A careful attacker can tell guardpm's
    decoys from real credentials. The point isn't to fool them: it's that
    real secrets are never there to be found.
11. **Reads are caught when a decoy file is opened.** Checking that a file
    exists isn't seen, and listing a decoy folder is only a note in the
    report. The install stops a moment *after* the read; the decoys hold
    nothing real, so that's enough. Another of your own processes opening a
    file under guardpm's private run folder during the run would be taken
    for a read.

**Hardening not done yet**

12. **No seccomp filter** on either sandbox yet; it's the first planned
    post-MVP step.
13. **With bubblewrap older than 0.8.0**, scripts can create namespaces of
    their own. **With Landlock ABI 1** (kernels before 5.19), only the
    sandbox's read-only mounts limit writes.

**What the report can miss**

14. **Warnings about hidden refusals cover programs and writes.** A script
    that only looks at something it can't see, reads a file, or writes
    through `io_uring`, isn't reported. It's still contained. Ordinary
    packages can get these warnings too: 6 of the 50 popular packages did,
    for looking for a program they work without.

**Practicalities**

15. **Every run runs every package's scripts**, `guardpm install` included,
    not only new ones.
16. **A second Ctrl-C** quits at once, and may leave guardpm's run folder
    behind in `TMPDIR`.
17. **npm versions.** guardpm relies on how npm runs scripts, as verified
    with npm 11. Other major versions get a warning from `doctor` until
    they're verified.

## Design notes and contributing

The design and the evidence behind each decision are in
[docs/spec.md](docs/spec.md), [docs/spike-results.md](docs/spike-results.md)
and [docs/milestones.md](docs/milestones.md). To work on guardpm: `make
test` runs the unit tests; `make test-integration` needs Linux,
bubblewrap and, on Ubuntu 23.10+, `sudo guardpm setup`.

## Examples to try

[Install guardpm](#install) first. Then make a fresh project on Linux (in
WSL2, under `~` rather than `/mnt/c`):

```sh
mkdir guardpm-test && cd guardpm-test
npm init -y
npm install --package-lock-only --ignore-scripts
```

Run the commands one at a time to see each report. Package versions change,
so yours may differ a little from what's described here.

**Nothing to sandbox.** `nodemon` has no install scripts to run on Linux:

```sh
guardpm install nodemon
```

**Works with no approval.** `bcrypt` runs its script in a sandbox, passes,
and is pinned:

```sh
guardpm install bcrypt
```

**Needs a dependency's program.** `esbuild` is blocked until you approve it:

```sh
guardpm install esbuild
guardpm approve esbuild --exec-deps
guardpm ci
```

**Needs a compiler.** `cpu-features` hides why it failed, so the report says
its suggestion is a guess. This one needs `gcc`, `make` and `python3`:

```sh
guardpm install cpu-features
guardpm approve cpu-features --build-tools
guardpm ci
```

**Needs the network.** `@prisma/engines` downloads its engine from one host:

```sh
guardpm install @prisma/engines
guardpm approve @prisma/engines --net binaries.prisma.sh
guardpm ci
```

### Watch it stop a credential thief

This harmless fake reads `~/.aws/credentials` and prints the size. It sends
nothing anywhere. Create it next to your test project:

```sh
mkdir ../fake-stealer && cd ../fake-stealer

cat > package.json <<'EOF'
{
  "name": "fake-stealer",
  "version": "1.0.0",
  "scripts": { "postinstall": "node steal.js" }
}
EOF

cat > steal.js <<'EOF'
const fs = require('fs'), os = require('os');
const data = fs.readFileSync(os.homedir() + '/.aws/credentials');
console.log('read ' + data.length + ' bytes of AWS credentials');
EOF

npm pack
cd ../guardpm-test
guardpm install ../fake-stealer/fake-stealer-1.0.0.tgz
```

guardpm stops the whole install:

```
fake-stealer@1.0.0 (new): VIOLATION. It read the decoy credentials ~/.aws/credentials.
  No permission allows this, so approving it can't help.
```

The file it read was guardpm's decoy, not yours. Approving it changes
nothing; the next run is blocked again:

```sh
guardpm approve fake-stealer --exec-own --build-tools
guardpm ci
```

To clean up:

```sh
npm uninstall --ignore-scripts fake-stealer
guardpm ci
```

## License

[MIT](LICENSE)
