// Builds corpus.json: the most-downloaded npm packages, and the
// most-downloaded of candidates.txt that have install scripts, each pinned to
// the version that was latest on the day. The candidates are picked by hand:
// so few popular packages have install scripts (7 of the first 1,597, in
// December 2026) that finding them by scanning would take many thousands of
// requests.
//
//   node corpus.mjs <npm-high-impact tarball folder> [top] [scripted]
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [dir, top = '100', scripted = '50'] = process.argv.slice(2);
const source = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
// Read as text: the list is someone else's module, and only its names matter.
const names = [...readFileSync(join(dir, 'lib/top-download.js'), 'utf8').matchAll(/^\s*'([^']+)',?$/gm)].map((m) => m[1]);

// The registry rate-limits scans this long, so answers are kept in .cache and
// a rerun carries on from there.
mkdirSync('.cache', { recursive: true });
async function getJSON(url, keep = (x) => x) {
  const file = join('.cache', createHash('sha256').update(url).digest('hex') + '.json');
  if (existsSync(file)) return JSON.parse(readFileSync(file, 'utf8'));
  for (let attempt = 0; ; attempt++) {
    const r = await fetch(url, { signal: AbortSignal.timeout(20000) });
    if (r.ok || r.status === 404) {
      const value = r.ok ? keep(await r.json()) : null;
      writeFileSync(file, JSON.stringify(value));
      return value;
    }
    if (attempt === 6) throw new Error(`${url}: HTTP ${r.status}`);
    const wait = Number(r.headers.get('retry-after')) || 2 ** attempt;
    await new Promise((done) => setTimeout(done, wait * 1000));
  }
}

async function mapLimit(items, limit, fn) {
  const out = new Array(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: limit }, async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]);
    }
  }));
  return out;
}

const week = {};
async function downloads(list) {
  // The bulk endpoint takes 128 names, but no scoped ones.
  const plain = list.filter((n) => !n.startsWith('@') && !(n in week));
  for (let i = 0; i < plain.length; i += 128) {
    const chunk = plain.slice(i, i + 128);
    const r = await getJSON(`https://api.npmjs.org/downloads/point/last-week/${chunk.join(',')}`);
    for (const n of chunk) week[n] = (chunk.length === 1 ? r : r[n])?.downloads ?? 0;
  }
  await mapLimit(list.filter((n) => n.startsWith('@') && !(n in week)), 3, async (n) => {
    week[n] = (await getJSON(`https://api.npmjs.org/downloads/point/last-week/${n}`))?.downloads ?? 0;
  });
}

const EVENTS = ['preinstall', 'install', 'postinstall'];
async function entry(name) {
  const m = await getJSON(`https://registry.npmjs.org/${name}/latest`,
    ({ version, scripts, gypfile }) => ({ version, scripts, gypfile }));
  if (!m) return null;
  const scripts = Object.fromEntries(EVENTS.filter((e) => m.scripts?.[e]).map((e) => [e, m.scripts[e]]));
  return { name, version: m.version, scripts, gypfile: m.gypfile === true };
}

const head = names.slice(0, Number(top) * 2);
await downloads(head);
head.sort((a, b) => week[b] - week[a]);
const topList = await mapLimit(head.slice(0, Number(top)), 3, entry);

const candidates = readFileSync('candidates.txt', 'utf8').split(/\s+/).filter(Boolean);
const withScripts = (await mapLimit(candidates, 3, entry)).filter((e) => e && (Object.keys(e.scripts).length > 0 || e.gypfile));
await downloads(withScripts.map((e) => e.name));
withScripts.sort((a, b) => week[b.name] - week[a.name]);

const finish = (list) => list.map((e, i) => ({ rank: i + 1, ...e, weeklyDownloads: week[e.name] }));
const corpus = {
  date: new Date().toISOString().slice(0, 10),
  source: `npm-high-impact@${source.version}, re-ranked by api.npmjs.org last-week downloads`,
  top: finish(topList.filter(Boolean)),
  scripted: finish(withScripts.slice(0, Number(scripted))),
};
writeFileSync('corpus.json', JSON.stringify(corpus, null, 2) + '\n');
console.log(`top ${corpus.top.length}, of which ${corpus.top.filter((e) => Object.keys(e.scripts).length || e.gypfile).length} have install scripts; scripted ${corpus.scripted.length}`);
