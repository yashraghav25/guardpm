#!/usr/bin/env bash
# M1 spike: probe how npm routes install-time scripts through --script-shell.
#
# Throwaway evidence-gathering code (see docs/milestones.md, M1). Product code
# never imports anything from spike/.
#
# Usage:  spike/npm-probes/run.sh
# Output: spike/npm-probes/results/ (committed as evidence, paths sanitised)
#         spike/npm-probes/.work/    (scratch, git-ignored)
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="$HERE/.work"
RESULTS="$HERE/results"
SHIM="$HERE/shim.js"
PROJ="$WORK/project"

for tool in node npm bwrap; do
  command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 2; }
done
chmod +x "$SHIM"

rm -rf "$WORK" "$RESULTS"
mkdir -p "$WORK/tarballs" "$WORK/stage" "$RESULTS"

# --- Isolate npm from the user's own config and cache -----------------------
export npm_config_userconfig="$WORK/npmrc"
: > "$npm_config_userconfig"
export npm_config_cache="$WORK/npm-cache"
export npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false
# Compile native addons against the locally installed Node headers instead of
# downloading them, so the offline rebuild probe is meaningful.
npm_config_nodedir="$(dirname "$(dirname "$(command -v node)")")"
export npm_config_nodedir

{
  echo "date:   $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "kernel: $(uname -r) $(uname -m)"
  echo "os:     $(. /etc/os-release && echo "$PRETTY_NAME")"
  echo "node:   $(node --version)"
  echo "npm:    $(npm --version)"
  echo "bwrap:  $(bwrap --version)"
  echo "nodedir: $npm_config_nodedir"
} > "$RESULTS/env.txt"

# --- Build fixture tarballs ---------------------------------------------------
pack() { # pack <fixture-dir>
  local src="$HERE/fixtures/$1" dst="$WORK/stage/$1"
  cp -r "$src" "$dst"
  cp "$HERE/fixtures/record.js" "$dst/record.js"
  sed -i "s#__TARBALLS__#$WORK/tarballs#g" "$dst/package.json"
  (cd "$dst" && npm pack --ignore-scripts --silent --pack-destination "$WORK/tarballs" >/dev/null)
}
# Leaves first: p-parent's package.json points at p-child and p-dup@2 tarballs.
for f in p-lifecycle p-gyp-only p-parallel-a p-parallel-b p-parallel-c \
         p-optional-fail p-dup-1 p-dup-2 p-child p-noscript p-prepare-only; do
  pack "$f"
done
pack p-parent

# --- Probe project and lockfile ----------------------------------------------
mkdir -p "$PROJ"
cp "$HERE/project/package.json" "$HERE/fixtures/record.js" "$PROJ/"
sed -i "s#__TARBALLS__#$WORK/tarballs#g" "$PROJ/package.json"
cd "$PROJ"
npm install --package-lock-only --ignore-scripts --silent
cp package-lock.json "$RESULTS/package-lock.json"

# --- Probe runner -------------------------------------------------------------
export PROBE_MARKERS PROBE_SHIM_LOG
run_probe() { # run_probe <name> <command...>
  local name="$1"; shift
  PROBE_MARKERS="$WORK/markers-$name"
  PROBE_SHIM_LOG="$RESULTS/$name.shim.jsonl"
  mkdir -p "$PROBE_MARKERS"
  : > "$PROBE_SHIM_LOG"
  local status=0
  "$@" > "$RESULTS/$name.out.txt" 2>&1 || status=$?
  echo "$status" > "$RESULTS/$name.exit"
  ls -1 "$PROBE_MARKERS" > "$RESULTS/$name.markers.txt"
  if [ "$status" != 0 ]; then
    # Did npm leave scripts running after it exited? Look again a bit later.
    sleep 3
    ls -1 "$PROBE_MARKERS" > "$RESULTS/$name.markers-late.txt"
  fi
  (find node_modules -name '*.node' -path '*/build/*' 2>/dev/null || true) | sort > "$RESULTS/$name.addons.txt"
  printf 'probe %-18s exit %-3s shim records %-3s markers %s\n' \
    "$name" "$status" "$(wc -l < "$PROBE_SHIM_LOG")" "$(wc -l < "$RESULTS/$name.markers.txt")"
}

# No network for the phases that must not need it. bwrap keeps our uid, so npm
# behaves exactly as for a normal user; only the network namespace differs.
offline() { bwrap --dev-bind / / --unshare-net -- "$@"; }

# P1. Fetch with scripts disabled. Script shell set anyway, to catch any leak.
run_probe fetch              npm ci --ignore-scripts --script-shell="$SHIM"

# P2. Rebuild offline, background scripts (npm's default): routing, order,
#     parallelism, identity, optional failure, implicit node-gyp.
run_probe rebuild            offline npm rebuild --script-shell="$SHIM"

# P3. Same again with --foreground-scripts, to see if that changes concurrency.
run_probe rebuild-foreground offline npm rebuild --script-shell="$SHIM" --foreground-scripts

# P4. Baseline: a normal `npm ci` with scripts, for comparison with rebuild.
rm -rf node_modules
run_probe ci                 npm ci --script-shell="$SHIM"

# P5. Rebuild offline WITHOUT nodedir and with an empty node-gyp header cache:
#     does the implicit node-gyp step need the network?
rm -rf node_modules/p-gyp-only/build
run_probe rebuild-no-nodedir env -u npm_config_nodedir npm_config_devdir="$WORK/empty-gyp-devdir" \
                             bwrap --dev-bind / / --unshare-net -- npm rebuild --script-shell="$SHIM"

# P6. Rebuild with npm 11's allowScripts enforcement switched on (no project
#     allowScripts field): what happens to unreviewed scripts?
run_probe rebuild-strict     offline npm rebuild --script-shell="$SHIM" --strict-allow-scripts

# --- Analyse, then sanitise machine-specific paths in committed evidence -----
node "$HERE/analyze.js" "$RESULTS" "$PROJ" > "$RESULTS/summary.md"
sed -i -e "s#$WORK#<work>#g" -e "s#$HERE#<spike>#g" -e "s#$HOME#<home>#g" "$RESULTS"/*
echo "summary: $RESULTS/summary.md"
