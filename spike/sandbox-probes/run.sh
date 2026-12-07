#!/usr/bin/env bash
# M2 spike: verify the sandbox building blocks (nested bwrap, Landlock,
# seccomp, socket forwarding, inotify, PID teardown, start-up cost) on this
# machine. Throwaway evidence-gathering code; see docs/milestones.md, M2.
#
# Usage:  spike/sandbox-probes/run.sh
#         RESULTS_DIR=... spike/sandbox-probes/run.sh   (e.g. a separate folder for CI)
# Exit:   0 if every probe passed, 1 if any failed, 2 if prerequisites are missing.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="$HERE/.work"
RESULTS="${RESULTS_DIR:-$HERE/results}"

for tool in go bwrap pgrep; do
  command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 2; }
done

rm -rf "$WORK" "$RESULTS"
mkdir -p "$WORK" "$RESULTS"

# Static binary: it is bind-mounted into sandboxes that only have /usr.
(cd "$HERE" && CGO_ENABLED=0 go build -o "$WORK/sbxprobe" .)

status=0
"$WORK/sbxprobe" run-all --work "$WORK" --results "$RESULTS" || status=$?

# Keep machine-specific paths out of the committed evidence.
sed -i -e "s#$WORK#<work>#g" -e "s#$HERE#<spike>#g" -e "s#$HOME#<home>#g" "$RESULTS"/*
echo "summary: $RESULTS/summary.md"
exit "$status"
