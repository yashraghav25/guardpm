// Prints the README's tables from results.json.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const r = JSON.parse(readFileSync(process.argv[2] ?? join(import.meta.dirname, 'results.json'), 'utf8'));
const count = (list) => list.reduce((n, p) => ({ ...n, [p.outcome]: (n[p.outcome] ?? 0) + 1 }), {});
console.log('top     ', r.top.length, count(r.top));
console.log('scripted', r.scripted.length, count(r.scripted));
console.log('rounds after the first', count(r.scripted.filter((p) => p.outcome === 'passed-after-approval').map((p) => ({ outcome: p.rounds.length - 1 }))));

const grants = {};
for (const p of r.scripted.filter((p) => p.outcome === 'passed-after-approval')) {
  for (const f of new Set(p.approvals.join(' ').match(/--[a-z-]+/g))) grants[f] = (grants[f] ?? 0) + 1;
}
console.log('grants', grants);
const loaded = r.scripted.filter((p) => p.load?.guardpm && p.load.npm);
console.log('load the same as with npm', loaded.filter((p) => p.load.guardpm === p.load.npm).length, 'of', loaded.length);
for (const p of loaded.filter((p) => p.load.guardpm !== p.load.npm)) console.log('  differs', p.name, p.load);
console.log('plain npm failed', r.scripted.filter((p) => p.plainNpm?.code).map((p) => p.name));

console.log('\n| Package | Weekly downloads | Result |\n|---|---|---|');
for (const p of r.scripted) {
  const flags = [...new Set(p.approvals.flatMap((a) => a.split(' ').slice(3).join(' ').split(/ (?=--)/)))].join(' ');
  const result = { passed: '✅ Works, no approval', 'passed-after-approval': `✅ Works with \`${flags}\``, blocked: '❌', 'not-lockable': '–', 'no-scripts': '✅' }[p.outcome] ?? p.outcome;
  console.log(`| \`${p.name}\` | ${(p.weeklyDownloads / 1e6).toFixed(1)}M | ${result} |`);
}
