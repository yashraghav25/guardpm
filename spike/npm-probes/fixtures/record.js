#!/usr/bin/env node
'use strict';
// Probe recorder, copied into every fixture package (and the root project) by run.sh.
// A lifecycle script calls `node record.js <event> [--sleep=MS] [--fail]`.
// It writes a marker file proving the script really executed, independent of
// whatever the recording shim logged.

const fs = require('fs');
const path = require('path');

const [event, ...flags] = process.argv.slice(2);
const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, 'package.json'), 'utf8'));
const markers = process.env.PROBE_MARKERS;

if (!markers) {
  // If npm or the shim stripped the environment, we want to know loudly.
  console.error(`${pkg.name}: PROBE_MARKERS is not set; environment was not passed through`);
  process.exit(3);
}

const start = Date.now();
const sleepFlag = flags.find((f) => f.startsWith('--sleep='));
const sleepMs = sleepFlag ? Number(sleepFlag.slice('--sleep='.length)) : 0;
if (sleepMs > 0) {
  // Synchronous sleep so the script's wall-clock span is easy to see in the logs.
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, sleepMs);
}

fs.writeFileSync(
  path.join(markers, `${pkg.name}@${pkg.version}.${event}`),
  JSON.stringify({ start, end: Date.now(), cwd: process.cwd() }) + '\n',
);

if (flags.includes('--fail')) {
  console.error(`${pkg.name}: failing on purpose`);
  process.exit(1);
}
