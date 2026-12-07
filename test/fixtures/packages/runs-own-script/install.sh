#!/bin/sh
# Run directly as `./install.sh`, so it needs execute permission on the
# package's own folder under guardpm (execOwnFiles, spec D7). Pure shell on
# purpose: it writes the same marker format as probe.js without needing node.
set -e
mkdir -p .probe
printf '%s\n' '{"package":"runs-own-script","version":"1.0.0","event":"install","pid":0,"actions":[{"action":"ownScript","args":[],"ok":true,"detail":"ran ./install.sh"}],"completed":true}' > .probe/install.json
