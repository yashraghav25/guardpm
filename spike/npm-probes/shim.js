#!/usr/bin/env node
'use strict';
// Recording stand-in for the future guardpm shim. npm is told to use this file
// as its script shell (--script-shell). For every script npm runs, we log what
// npm handed us (argv, cwd, identifying env vars), then run the script with
// /bin/sh exactly as npm would have, and log how it ended.
//
// Log format: one JSON object per line in $PROBE_SHIM_LOG, a "start" record and
// an "end" record per invocation, joined by `id`. Each record is a single
// appendFileSync call (O_APPEND), so parallel invocations don't interleave.

const fs = require('fs');
const { spawnSync } = require('child_process');

const LOG = process.env.PROBE_SHIM_LOG;
if (!LOG) {
  console.error('probe shim: PROBE_SHIM_LOG is not set; environment was not passed through');
  process.exit(97);
}

// Values worth recording verbatim. Everything else npm_* is recorded by name
// only, so user config values (which could hold tokens) never reach the log.
const KEEP_VALUES = new Set([
  'npm_package_name',
  'npm_package_version',
  'npm_package_json',
  'npm_package_integrity',
  'npm_package_resolved',
  'npm_package_optional',
  'npm_lifecycle_event',
  'npm_lifecycle_script',
  'npm_command',
  'npm_config_script_shell',
  'npm_config_ignore_scripts',
  'npm_config_node_gyp',
  'npm_node_execpath',
  'npm_execpath',
  'INIT_CWD',
]);

const argv = process.argv.slice(2);
const id = `${process.pid}-${Date.now()}`;

function log(record) {
  fs.appendFileSync(LOG, JSON.stringify(record) + '\n');
}

const env = {};
for (const name of Object.keys(process.env).sort()) {
  if (KEEP_VALUES.has(name)) env[name] = process.env[name];
}

log({
  phase: 'start',
  id,
  t: Date.now(),
  pid: process.pid,
  ppid: process.ppid,
  cwd: process.cwd(),
  argv,
  env,
  npmVarNames: Object.keys(process.env).filter((n) => n.startsWith('npm_')).sort(),
  envCount: Object.keys(process.env).length,
});

const result = spawnSync('/bin/sh', argv, { stdio: 'inherit' });

log({
  phase: 'end',
  id,
  t: Date.now(),
  status: result.status,
  signal: result.signal,
  error: result.error ? String(result.error) : null,
});

if (result.status !== null) process.exit(result.status);
process.exit(1);
