# M1 spike — npm behaviour probes

Throwaway evidence-gathering code for milestone M1. Product code never imports
anything from `spike/`. Findings are written up in
[`docs/spike-results.md`](../../docs/spike-results.md).

## What it does

1. Packs the fixture packages in `fixtures/` into local tarballs. Each script calls
   `record.js`, which writes a marker file proving it really ran.
2. Builds a probe project (`project/`) that depends on them, including an
   optional dependency, a nested duplicate, and a `binding.gyp`-only package.
3. Runs npm six ways with `shim.js` as `--script-shell`. The shim logs what npm
   hands it, then runs the script with `/bin/sh`.

| Probe | Command | Network |
|---|---|---|
| `fetch` | `npm ci --ignore-scripts` | on |
| `rebuild` | `npm rebuild` | **off** (bwrap `--unshare-net`) |
| `rebuild-foreground` | `npm rebuild --foreground-scripts` | off |
| `ci` | `npm ci` (baseline) | on |
| `rebuild-no-nodedir` | `npm rebuild` without `npm_config_nodedir`, empty node-gyp cache | off |
| `rebuild-strict` | `npm rebuild --strict-allow-scripts` | off |

4. `analyze.js` turns the logs into `results/summary.md`. Machine-specific paths
   in `results/` are replaced with `<work>`, `<spike>` and `<home>`.

## Run

```bash
spike/npm-probes/run.sh      # about 20 s; needs node, npm, bwrap, gcc/make/python3
```

Scratch files go to `spike/npm-probes/.work/` (git-ignored). Results are
overwritten on every run.
