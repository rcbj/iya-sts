// Every named job ran, passed, and a scenario ran over every gateway.
const fs = require('fs'), path = require('path');
const files = [];
(function walk(d) { for (const e of fs.readdirSync(d, { withFileTypes: true })) {
  const p = path.join(d, e.name);
  if (e.isDirectory()) walk(p); else if (e.isFile()) files.push(p); } })('tests/report');
const jobs = files.filter(f => path.basename(f) === 'summary.json')
  .flatMap(f => JSON.parse(fs.readFileSync(f, 'utf8')).jobs.map(j => ({ ...j, dir: path.dirname(f) })));
let bad = 0;
for (const name of process.argv[2].split(',')) {
  const mine = jobs.filter(j => String(j.name).replace(/\.js$/, '') === name);
  if (!mine.length) { console.log(`GAP ${name}: NOT RUN AT ALL`); bad++; }
  for (const j of mine) {
    const log = files.filter(f => f.startsWith(j.dir) && !/summary\.json$|report\.(html|xml)$/.test(f) && path.basename(f).replace(/-/g, '_').includes(name))
      .map(f => fs.readFileSync(f, 'utf8')).join('\n');
    const over = (/(\d+ checks passed over [^.]*)\./.exec(log) || [])[1] || '';
    const gone = [...new Set((log.match(/NOT RUN over [^:]*|NOT COVERED[^"]{0,300}/g) || []))];
    const e2e = name.startsWith('sts_agent_e2e_');
    const all = !e2e || (/checks passed over/.test(over) && ['agentgateway', 'contextforge', 'bifrost', 'obot'].every(g => over.includes(g)));
    const ok = j.status === 'passed' && all && !gone.some(g => g.startsWith('NOT RUN'));
    if (!ok) bad++;
    console.log(`GAP ${ok ? 'ok ' : 'BAD'} ${name}: ${j.status}, ${j.assertions} assertions (${j.assertionsFailed} failed), ${Math.round(j.ms / 1000)}s; ${over} ${j.why || ''} ${gone.join(' | ')}`);
    if (j.status !== 'passed') console.log('GAP     ' + JSON.stringify(j.failures).slice(0, 3000));
  }
}
process.exit(bad ? 1 : 0);
