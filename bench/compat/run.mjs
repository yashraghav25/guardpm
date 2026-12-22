// Runs guardpm against every package in corpus.json, one fresh project each
// (docs/benchmarks.md, section 2), and writes results.json.
//
//   node run.mjs <guardpm binary> <work folder> [--set top|scripted] [--jobs N] [--only name,name]
//
// For each package: lock it, `guardpm ci` with no policy, then apply exactly
// the approvals the report suggests and run again, up to MAX_ROUNDS times.
// Packages with install scripts are also installed with plain `npm ci`, for
// comparison: in a bubblewrap sandbox with network and an empty home, because
// that run executes the scripts with no guardpm around them.
import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, readlinkSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { cpus } from 'node:os';
import { dirname, join, relative } from 'node:path';

const MAX_ROUNDS = 5;
const TIME_LIMIT = 8 * 60_000;

const args = process.argv.slice(2);
const option = (name, fallback) => {
  const i = args.indexOf(name);
  return i < 0 ? fallback : args.splice(i, 2)[1];
};
const only = option('--only', '').split(',').filter(Boolean);
const sets = option('--set', 'top,scripted').split(',');
const jobs = Number(option('--jobs', Math.max(1, Math.floor(cpus().length / 2))));
const guardpm = realpathSync(args[0]);
mkdirSync(args[1], { recursive: true });
const work = realpathSync(args[1]);

const here = import.meta.dirname;
const corpus = JSON.parse(readFileSync(join(here, 'corpus.json'), 'utf8'));
const home = join(work, 'home');
const caches = { guardpm: join(work, 'cache'), npm: join(work, 'cache-npm') };
for (const d of [home, ...Object.values(caches)]) mkdirSync(d, { recursive: true });

const env = (cache) => ({
  PATH: process.env.PATH, HOME: home, LANG: 'C.UTF-8',
  npm_config_cache: cache, npm_config_audit: 'false', npm_config_fund: 'false', npm_config_update_notifier: 'false',
});

function run(cmd, argv, cwd, cache) {
  return new Promise((done) => {
    const start = performance.now();
    const p = spawn(cmd, argv, { cwd, env: env(cache), stdio: ['ignore', 'pipe', 'pipe'], timeout: TIME_LIMIT });
    let out = '';
    for (const s of [p.stdout, p.stderr]) s.on('data', (d) => { out = (out + d).slice(-20000); });
    p.on('error', (e) => done({ code: -1, out: String(e), ms: 0 }));
    p.on('close', (code) => done({ code: code ?? -1, out, ms: Math.round(performance.now() - start) }));
  });
}

const nodePrefix = dirname(dirname(realpathSync(process.execPath)));
function boxed(dir, extra, argv) {
  const ro = (p) => ['--ro-bind', p, p];
  return run('bwrap', [
    '--unshare-all', '--die-with-parent', '--new-session',
    ...ro('/usr'), ...(nodePrefix.startsWith('/usr') ? [] : ro(nodePrefix)),
    ...['bin', 'sbin', 'lib', 'lib64'].flatMap((d) => ['--symlink', `usr/${d}`, `/${d}`]),
    ...['/etc/ssl', '/etc/alternatives', '/etc/passwd', '/etc/group', '/etc/nsswitch.conf', '/etc/hosts', '/etc/os-release'].flatMap(ro),
    '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--tmpfs', home,
    '--bind', dir, dir, ...extra, '--chdir', dir, ...argv,
  ], dir, caches.npm);
}

const plainNpm = (dir) => boxed(dir,
  ['--share-net', '--ro-bind', realpathSync('/etc/resolv.conf'), '/etc/resolv.conf', '--bind', caches.npm, caches.npm],
  ['npm', 'ci', '--dangerously-allow-all-scripts']);

// What importing the package does: "loads", or the error.
async function load(dir, name) {
  const code = `import(${JSON.stringify(name)}).then(() => 'loads', (e) => 'fails: ' + String(e.code ?? e.message).split('\\n')[0]).then((r) => { console.log('\\nRESULT ' + r); process.exit(0); })`;
  const r = await boxed(dir, [], ['timeout', '30', 'node', '--input-type=module', '-e', code]);
  return r.out.match(/^RESULT (.*)$/m)?.[1] ?? `no result (exit ${r.code})`;
}

function tree(root) {
  const files = new Map();
  const walk = (dir) => {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name);
      const st = lstatSync(p);
      if (st.isDirectory()) walk(p);
      else files.set(relative(root, p), st.isSymbolicLink() ? `-> ${readlinkSync(p)}` : createHash('sha256').update(readFileSync(p)).digest('hex'));
    }
  };
  if (existsSync(root)) walk(root);
  return files;
}

function treeDiff(a, b) {
  const diff = [];
  for (const [p, h] of a) if (b.get(p) !== h) diff.push(b.has(p) ? `differs: ${p}` : `only with guardpm: ${p}`);
  for (const p of b.keys()) if (!a.has(p)) diff.push(`only with npm: ${p}`);
  return { count: diff.length, files: diff.sort().slice(0, 10) };
}

function summary(report) {
  return {
    exitCode: report.exitCode,
    packages: report.packages.map(({ name, version, verdict, durationMs, triedToExecute, deniedHosts, hardBlocks, approve, output, optional, timedOut }) =>
      ({ name, version, verdict, durationMs, triedToExecute, deniedHosts, hardBlocks, approve, output, optional, timedOut })),
    warnings: report.warnings, error: report.error, stopped: report.stopped,
  };
}

async function check(pkg) {
  const dir = join(work, 'projects', pkg.name.replace('/', '__'));
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'compat', version: '1.0.0', private: true, dependencies: { [pkg.name]: pkg.version } }));
  const result = { name: pkg.name, version: pkg.version, rank: pkg.rank, weeklyDownloads: pkg.weeklyDownloads, rounds: [], approvals: [] };

  const lock = await run('npm', ['install', '--package-lock-only', '--ignore-scripts'], dir, caches.guardpm);
  if (lock.code !== 0) return { ...result, outcome: 'not-lockable', detail: lock.out.slice(-1500) };

  for (let round = 1; ; round++) {
    const file = join(dir, 'report.json');
    rmSync(file, { force: true });
    const r = await run(guardpm, ['ci', '--json', 'report.json'], dir, caches.guardpm);
    if (!existsSync(file)) return { ...result, outcome: 'crash', detail: r.out.slice(-3000) };
    const report = JSON.parse(readFileSync(file, 'utf8'));
    result.rounds.push({ ms: r.ms, ...summary(report) });
    result.installed = report.totals.installed;
    result.withScripts = report.totals.withScripts;
    if (r.code !== 0 && report.packages.length === 0) result.detail = r.out.slice(-1500);
    if (r.code === 0) {
      result.outcome = result.withScripts === 0 ? 'no-scripts' : round === 1 ? 'passed' : 'passed-after-approval';
      break;
    }
    const suggested = [...new Set(report.packages.map((p) => p.approve).filter(Boolean))].filter((a) => !result.approvals.includes(a));
    if (suggested.length === 0 || round === MAX_ROUNDS) {
      result.outcome = 'blocked';
      break;
    }
    for (const a of suggested) {
      const [, ...argv] = a.split(' ');
      const done = await run(guardpm, argv, dir, caches.guardpm);
      if (done.code !== 0) result.detail = `${a}: ${done.out}`;
      result.approvals.push(a);
    }
  }

  if (result.withScripts > 0) {
    const mine = tree(join(dir, 'node_modules'));
    result.load = { guardpm: result.outcome === 'blocked' ? undefined : await load(dir, pkg.name) };
    const plain = await plainNpm(dir);
    result.plainNpm = { code: plain.code, ms: plain.ms };
    if (plain.code !== 0) result.plainNpm.detail = plain.out.slice(-1500);
    else result.load.npm = await load(dir, pkg.name);
    if (plain.code === 0 && result.outcome !== 'blocked') result.treeDiff = treeDiff(mine, tree(join(dir, 'node_modules')));
  }
  return result;
}

const out = join(work, 'results');
mkdirSync(out, { recursive: true });
const seen = new Set();
const queue = sets.flatMap((s) => corpus[s]).filter((p) => (only.length === 0 || only.includes(p.name)) && !seen.has(p.name) && seen.add(p.name));
let done = 0;
await Promise.all(Array.from({ length: jobs }, async () => {
  for (let pkg; (pkg = queue.shift());) {
    const r = await check(pkg);
    writeFileSync(join(out, `${pkg.name.replace('/', '__')}.json`), JSON.stringify(r, null, 2) + '\n');
    console.log(`${++done} ${r.outcome.padEnd(22)} ${pkg.name}@${pkg.version}  ${r.approvals.join('; ')}`);
  }
}));

const version = (cmd, ...a) => execFileSync(cmd, a, { encoding: 'utf8' }).trim();
const readResults = (list) => list.map((p) => join(out, `${p.name.replace('/', '__')}.json`)).filter(existsSync).map((f) => JSON.parse(readFileSync(f, 'utf8')));
const results = JSON.stringify({
  date: new Date().toISOString().slice(0, 10),
  corpusDate: corpus.date,
  environment: { guardpm: version(guardpm, 'version'), node: process.version, npm: version('npm', '--version'), bubblewrap: version('bwrap', '--version'), kernel: version('uname', '-r') },
  top: readResults(corpus.top),
  scripted: readResults(corpus.scripted),
}, null, 1);
// Without this machine's paths: they hold a user name.
writeFileSync(join(here, 'results.json'), results.replaceAll(join(work, 'projects'), '<projects>').replaceAll(work, '<work>').replaceAll(process.env.HOME, '~') + '\n');
