'use strict';

// The homepage as a reader has it: pages and index from the real builders, the
// real script, and stand-ins for the document, the network and the clock.

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');
const { documentOf } = require('./dom.js');

const script = fs.readFileSync(path.join(__dirname, '../docs/logic.js'), 'utf8');
const early = page => /<script>\s*(\/\/ A search that comes .*?)<\/script>/s.exec(page)[1];
const BUILT = '2026-10-21T12:00:00+00:00';
const poc = name => `https://github.com/owner/${name}`;

/** A built site in a folder of its own. Each entry gets what it lacks. */
function build(t, entries, { docs = {}, built = BUILT, file } = {}) {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'pocindex-'));
  t.after(() => fs.rmSync(out, { recursive: true }));
  const full = entries.map(([cve, desc = '', more = {}]) => ({ cve, desc, poc: [poc(`poc-${cve.slice(9)}`)], published: '2026-01-01', ...more }));
  const given = { 'CVE_list.json': full, 'trending_poc.json': { generated: built, total_cves: full.length, with_pocs: full.length, items: [], landed: [] } };
  for (const name of ['cve_metadata', 'epss', 'kev', 'nuclei', 'repo_meta', 'archives']) given[`${name}.json`] = {};
  execFileSync('python3', [path.join(__dirname, 'search_site.py')], { input: JSON.stringify({ out, file, docs: { ...given, ...docs } }), stdio: ['pipe', 'ignore', 'inherit'] });
  return out;
}

function clockOf(settled) {
  const tasks = new Map();
  let id = 0;
  return {
    now: Date.parse('2026-10-21T15:00:00Z'),
    set(task, wait = 0, every = 0) { tasks.set(++id, { task, due: this.now + wait, every }); return id; },
    clear(key) { tasks.delete(key); },
    async pass(ms) {
      const end = this.now + ms;
      for (;;) {
        const [key, next] = [...tasks].filter(each => each[1].due <= end).sort((a, b) => a[1].due - b[1].due)[0] || [];
        if (!next) break;
        this.now = Math.max(this.now, next.due);
        if (next.every) next.due += next.every;
        else tasks.delete(key);
        next.task();
        await settled();
      }
      this.now = end;
    }
  };
}

/** The homepage of a site, opened at an address. net(url, options) may answer in place of the server. */
async function visit(site, { address = '/', net = () => undefined, page = fs.readFileSync(path.join(site, 'index.html'), 'utf8'),
                             wide = false, before = () => {}, ranges = true, kind = 'navigate' } = {}) {
  const work = new Set();
  function counted(promise) {
    work.add(promise);
    const done = () => work.delete(promise);
    promise.then(done, done);
    return promise;
  }
  /** Until what was started has come to its end, but for what a test holds back. Unpacking runs outside of this thread. */
  async function settled() {
    for (let quiet = 0; quiet < 6;) {
      await new Promise(resolve => setImmediate(resolve));
      await new Promise(resolve => setTimeout(resolve, 0));
      quiet = work.size ? 0 : quiet + 1;
    }
  }
  const clock = clockOf(settled);
  const document = documentOf(page);
  const window = Object.assign(document.createElement('window'), {});
  document.window = window;
  const asked = [], errors = [];
  const reading = { site };
  const fetch = async (url, options = {}) => {
    const range = options.headers?.Range;
    asked.push(range ? `${url} ${range}` : url);
    const given = await net(url, options);
    if (given) return given;
    const name = new URL(url, 'https://pocindex.io').pathname.slice(1) || 'index.html';
    const file = path.join(reading.site, /\.\w+$/.test(name) ? name : `${name}.html`);
    if (!fs.existsSync(file)) return new Response('', { status: 404 });
    const bytes = fs.readFileSync(file);
    const [, start, end] = /bytes=(\d+)-(\d+)/.exec(range) || [];
    return start && ranges ? new Response(bytes.subarray(+start, +end + 1), { status: 206, headers: { 'Content-Range': `bytes ${start}-${end}/${bytes.length}` } })
      : new Response(bytes);
  };
  const marks = new Set();
  const location = Object.assign(new URL(address, 'https://pocindex.io'), { reload() { location.reloaded = true; } });
  const context = vm.createContext({
    document, window, location, fetch, console: { warn: message => errors.push(message) },
    Response: class extends Response { arrayBuffer() { return counted(super.arrayBuffer()); } },
    Blob, TextDecoder, DecompressionStream, URL, URLSearchParams, StaticRange: class { constructor(range) { Object.assign(this, range); } },
    Highlight: class { add(range) { marks.add(range); } clear() { marks.clear(); } }, CSS: { highlights: new Map() }, NodeFilter: { SHOW_TEXT: 4 },
    DOMParser: class { parseFromString(html) { return documentOf(html); } }, Event: class { constructor(type, options) { Object.assign(this, options, { type }); } },
    history: { replaceState: (_, __, to) => { location.href = new URL(to, location).href; } },
    matchMedia: query => ({ matches: query === '(min-width: 900px)' ? wide : assert.fail(query) }),
    performance: { getEntriesByType: () => [{ type: kind }] },
    AbortSignal: { timeout(ms) { const control = new AbortController(); clock.set(() => control.abort(new Error('Too late')), ms); return control.signal; } },
    setTimeout: (task, wait) => clock.set(task, wait), clearTimeout: key => clock.clear(key), setInterval: (task, every) => clock.set(task, every, every)
  });
  vm.runInContext('Date.now = () => clockNow()', Object.assign(context, { clockNow: () => clock.now }));
  vm.runInContext(early(page), context);
  before(document);
  const one = name => document.querySelector(`[data-${name}]`);
  const visited = {
    document, window, context, clock, asked, errors, location, reading, one, settled,
    run: () => vm.runInContext(script, context),
    get status() { return one('status').textContent; },
    get rows() { return one('results').hidden ? [] : one('rows').querySelectorAll('.result-row'); },
    get found() { return this.rows.map(row => row.querySelector('.result-id').textContent); },
    get said() { return one('results').hidden ? '' : one('rows').querySelector('.empty')?.textContent || ''; },
    get waiting() { return 'waiting' in document.documentElement.dataset; },
    /** What is marked, as text. */
    get marked() { return this.markedIn(document); },
    markedIn(part) {
      return [...marks].filter(({ startContainer }) => part.contains(startContainer.parentNode)).map(({ startContainer, startOffset, endOffset }) => startContainer.data.slice(startOffset, endOffset));
    },
    async type(text) {
      one('search').value = text;
      one('search').dispatchEvent({ type: 'input', bubbles: true });
      await clock.pass(100);
      await settled();
    },
    async press(selector) {
      const button = typeof selector === 'string' ? document.querySelector(selector) : selector;
      assert.ok(button, `Nothing to press at ${selector}`);
      button.click();
      await settled();
    },
    /** Every row a search finds, without the page. */
    async search(query, wanted = {}) {
      Object.assign(context, { asks: { query, sort: 'RELEVANCE', kev: false, ...wanted, severity: new Set(wanted.severity), source: new Set(wanted.source) } });
      const [found, rows] = await vm.runInContext('opened().then(from => search(from, asks)).then(async found => [found, await rowsOf(found, 0, 1000)])', context);
      return Object.assign(Array.from(rows, row => row.querySelector('.result-id').textContent), { corrected: found.corrected });
    }
  };
  if (kind === 'navigate') visited.run();
  await settled();
  return visited;
}

/** What each query finds, among these entries. */
async function searches(t, entries, options) {
  const page = await visit(build(t, entries, options));
  return (query, wanted) => page.search(query, wanted);
}

/* ---- what a search finds ---- */

test('repository name prefixes beat incidental prose without joining numbered filenames', async t => {
  const search = await searches(t, [
    ['CVE-2004-0660', 'XSS in (1) show_archives.php, (2) show_news.php', { poc: [], edb: ['https://www.exploit-db.com/exploits/24238'] }],
    ['CVE-2026-109618', 'RCE via OOM corruption', { poc: ['https://github.com/researcher/php2shell-poc'] }],
    ['CVE-2026-1000', 'A report mentions php2shell in passing.', { poc: ['https://github.com/researcher/unrelated'] }],
    ['CVE-2026-2000', 'Unrelated', { poc: ['https://github.com/myphp2shell/unrelated'] }]
  ]);
  for (const query of ['php2sh', 'php2shell', 'PHP2Shell']) assert.deepEqual([...await search(query)], ['CVE-2026-109618', 'CVE-2026-1000'], query);
});

test('a name is found with any separator, a version only with separators at the right places', async t => {
  const search = await searches(t, [
    ...[0, 1, 2].map(at => [`CVE-2026-100${at}`, 'PANOS vulnerability']), ['CVE-2026-1003', 'PAN-OS vulnerability'],
    ['CVE-2026-2000', 'Pending details', { poc: [poc('lab-pan_os-poc')] }],
    ['CVE-2026-3000', 'Widget 1.1.29 is affected'], ['CVE-2026-3001', 'Widget 11.2.9 is affected'],
    ['CVE-2026-3002', 'Build 1129 is affected'], ['CVE-2026-1129', 'Unrelated'], ['CVE-2026-3003', 'Pending', { poc: [poc('widget-1-1-29')] }]
  ]);
  for (const query of ['panos', 'pan-os', 'pan_os', 'pan.os']) assert.equal((await search(query)).length, 5, query);
  assert.deepEqual([...await search('1.1.29')].sort(), ['CVE-2026-3000', 'CVE-2026-3003']);
  assert.deepEqual([...await search('11.2.9')], ['CVE-2026-3001']);
  assert.equal((await search('1129'))[0], 'CVE-2026-1129');
});

test('an exact CVE beats a longer number, in every spelling it is pasted in', async t => {
  const search = await searches(t, ['CVE-2026-1234', 'CVE-2026-12345', 'CVE-2026-9876'].map(cve =>
    [cve, 'Related issue CVE-2026-1234', { poc: [poc('CVE-2026-1234')] }]), { docs: { 'kev.json': { 'CVE-2026-12345': ['2026-10-21', 0] } } });
  for (const query of ['CVE-2026-1234', 'cve20261234', 'CVE 2026 1234', 'cve_2026_1234', '2026-1234']) assert.equal((await search(query))[0], 'CVE-2026-1234', query);
});

test('words that are one name outrank scattered ones, and exclusions hold', async t => {
  const search = await searches(t, [
    ['CVE-2026-1000', 'PHP 2 allows users to execute shell commands'],
    ['CVE-2026-109618', 'RCE via OOM corruption', { poc: [poc('php2shell-poc')] }],
    ['CVE-2026-109619', 'RCE via stale global state', { poc: [poc('lab-php-2-shell')] }]
  ]);
  assert.deepEqual([...await search('php 2 shell')].slice(0, 2).sort(), ['CVE-2026-109618', 'CVE-2026-109619']);
  assert.deepEqual([...await search('php 2 shell -oom')], ['CVE-2026-109619', 'CVE-2026-1000']);
  assert.deepEqual([...await search('php 2 shell -"stale global"')], ['CVE-2026-109618', 'CVE-2026-1000']);
  assert.deepEqual([...await search('"php 2 shell"')], ['CVE-2026-109619']);
});

test('a quoted phrase stands in the text as it is, whatever its pairs of words do', async t => {
  const search = await searches(t, [
    ['CVE-2026-1000', 'alpha beta gamma beta delta beta'], ['CVE-2026-1001', 'alpha beta delta beta gamma beta'],
    ['CVE-2026-1002', 'Pending', { title: 'Alpha beta', vendor: ['Gamma'] }], ['CVE-2026-1003', 'fs/proc/array.c calls proc/base.c'],
    ['CVE-2026-1004', 'an error in fs/proc/base.c'], ['CVE-2026-1005', 'the end is alpha beta', { poc: [poc('gamma')] }]
  ]);
  assert.deepEqual([...await search('"alpha beta gamma"')].sort(), ['CVE-2026-1000', 'CVE-2026-1002']);
  assert.deepEqual([...await search('"alpha beta gam"')].sort(), ['CVE-2026-1000', 'CVE-2026-1002']);
  assert.deepEqual([...await search('beta -"alpha beta gamma"')].sort(), ['CVE-2026-1001', 'CVE-2026-1005']);
  assert.deepEqual([...await search('fs/proc/base')], ['CVE-2026-1004']);
});

test('repository and file names outrank matching owners and the parts of an address', async t => {
  const search = await searches(t, [
    ['CVE-2026-1000', 'Pending details', { poc: [poc('project/blob/main/issue.py')] }],
    ['CVE-2026-2000', 'An issue in the main component', { poc: [poc('unrelated')] }],
    ['CVE-2026-3000', 'Pending details', { poc: [poc('main-poc')] }],
    ['CVE-2026-4000', 'Pending details', { poc: [poc('project/blob/ref/main.py')] }],
    ['CVE-2026-5000', 'Pending details', { poc: ['https://github.com/main/unrelated'] }]
  ]);
  const found = await search('main');
  assert.deepEqual(found.slice(0, 2).sort(), ['CVE-2026-3000', 'CVE-2026-4000']);
  assert.equal(found[2], 'CVE-2026-2000');
});

test('the folders of a collection stay searchable without outranking the subject', async t => {
  const template = name => `https://github.com/projectdiscovery/nuclei-templates/blob/main/${name}.yaml`;
  const search = await searches(t, [
    ['CVE-2026-1000', 'Pending details', { poc: [], nuclei: [template('http/cves/2026/example')] }],
    ['CVE-2026-2000', 'HTTP request smuggling'],
    ['CVE-2026-3000', 'Pending details', { poc: [], nuclei: [template('misc/http-smuggling')] }]
  ]);
  assert.deepEqual([...await search('http')].slice(0, 2), ['CVE-2026-3000', 'CVE-2026-2000']);
  assert.equal((await search('nuclei')).length, 2);
});

test('a title, vendor or product says what a CVE is about, and a word in the opening more than a late one', async t => {
  const filler = 'x '.repeat(45);
  const search = await searches(t, [
    ['CVE-2026-1000', `${filler}acme ${filler}`], ['CVE-2026-1001', 'acme in the opening'], ['CVE-2026-1002', 'Pending', { product: ['Acme Widget'] }],
    ['CVE-2026-1003', 'Pending', { vendor: ['Acme'] }], ['CVE-2026-1004', `${filler.repeat(4)}acme`], ['CVE-2026-1005', 'Pending', { poc: ['https://github.com/acme/poc'] }]
  ]);
  assert.deepEqual([...await search('acme')], ['CVE-2026-1003', 'CVE-2026-1002', 'CVE-2026-1001', 'CVE-2026-1000', 'CVE-2026-1004', 'CVE-2026-1005']);
});

test('slang finds what it stands for', async t => {
  const search = await searches(t, [
    ['CVE-2026-1000', 'WordPress SQL injection'], ['CVE-2026-2000', 'Widget SQL injection'],
    ['CVE-2026-3000', 'SQL database error with command injection'], ['CVE-2026-4000', 'remote code, then code execution'],
    ['CVE-2021-44228', 'Apache Log4j remote code execution']
  ]);
  assert.deepEqual([...await search('sqli')].sort(), ['CVE-2026-1000', 'CVE-2026-2000']);
  assert.deepEqual([...await search('"sql injection" -wordpress')], ['CVE-2026-2000']);
  assert.deepEqual([...await search('rce')], ['CVE-2021-44228']);
  assert.deepEqual([...await search('RCE -apache')], []);
});

test('short names need their signs, and other short words end where they are typed', async t => {
  const search = await searches(t, [
    ['CVE-2026-1000', 'Visual C++ runtime'], ['CVE-2026-1001', 'A flaw in libstdc'], ['CVE-2026-1002', 'The .NET Framework'],
    ['CVE-2026-1003', 'A network flaw in ASP.NET'], ['CVE-2026-1004', 'A C# library'], ['CVE-2026-1005', 'Drive C: is open']
  ]);
  assert.deepEqual([...await search('c++')], ['CVE-2026-1000']);
  assert.deepEqual([...await search('.net')], ['CVE-2026-1002']);
  assert.deepEqual([...await search('asp.net')], ['CVE-2026-1003']);
  assert.deepEqual([...await search('c#')], ['CVE-2026-1004']);
  assert.deepEqual([...await search('visual c++')], ['CVE-2026-1000']);
  assert.deepEqual([...await search('c:')].sort(), ['CVE-2026-1000', 'CVE-2026-1004', 'CVE-2026-1005']);
  for (const query of ['++', '...', '""', '--', '-!']) assert.deepEqual([...await search(query)], [], query);
  assert.deepEqual([...await search('network !')], ['CVE-2026-1003']);
  assert.equal((await search('-visual')).length, 5, 'an exclusion alone leaves the rest');
});

test('several exploits that carry the name say more than one, then come exploited, likelier and newer CVEs', async t => {
  const links = (...names) => ({ poc: names.map(poc) });
  const search = await searches(t, [
    ['CVE-2026-1000', 'Pending', links('gadget-a', 'other')], ['CVE-2026-1001', 'Pending', links('gadget-a', 'gadget-b')],
    ['CVE-2026-2000', 'Pending', links('widget-a')], ['CVE-2026-2001', 'Pending', links('widget-b')], ['CVE-2026-2002', 'Pending', links('widget-c')],
    ['CVE-2026-2003', 'Pending', links('widget-d')]
  ], { docs: { 'kev.json': { 'CVE-2026-2001': ['2026-10-01', 1] }, 'epss.json': { 'CVE-2026-2000': [0.5, 0.9] } } });
  assert.deepEqual([...await search('gadget')], ['CVE-2026-1001', 'CVE-2026-1000']);
  assert.deepEqual([...await search('widget')], ['CVE-2026-2001', 'CVE-2026-2000', 'CVE-2026-2003', 'CVE-2026-2002']);
});

test('a typo is corrected to the most used word one letter away, a number never', async t => {
  const search = await searches(t, [
    ['CVE-2026-1000', 'WordPress widget'], ['CVE-2026-1001', 'nginx gadget l2390dw'], ['CVE-2026-1002', 'nginx budget'],
    ['CVE-2026-1003', 'budget', { poc: ['https://example.org/onlyhere'] }]
  ]);
  for (const [query, corrected, found] of [['wordprss', 'wordpress', 1], ['wdiget', 'widget', 1], ['bugdet', 'budget', 2], ['l2391dw', 'l2390dw', 1]]) {
    const answer = await search(query);
    assert.deepEqual([answer.corrected, answer.length], [corrected, found], query);
  }
  // Another number is another CVE, a quoted word is meant, and a word of one address is no word.
  for (const query of ['CVE-2026-1005', 'cve20261005 -absent', '1005', 'zzz', 'zzzzqq', '"wdiget"', 'onlyhre', 'nginx wdiget', 'wdiget zzzzqq']) {
    const answer = await search(query);
    assert.deepEqual([answer.corrected, answer.length], ['', 0], query);
  }
});

test('a typo gives way to the word that goes with the rest, also if someone else made it', async t => {
  const common = [...'abcdefghijkl'].map(letter => ` k${letter.repeat(3)}`).join('');
  const search = await searches(t, [
    ['CVE-2026-1000', `Linux kernel${common}`], ['CVE-2026-1001', `Linux kernel${common}`], ['CVE-2026-1002', 'kernel'], ['CVE-2026-1003', 'Beware of the kernl'],
    ['CVE-2026-1004', 'Apache Struts'], ['CVE-2026-1005', 'stats of a router'], ['CVE-2026-1006', 'stats of a printer'], ['CVE-2026-1007', 'stats of a camera'],
    ['CVE-2026-1008', 'Citrix disk'], ['CVE-2026-1009', 'desk'], ['CVE-2026-1010', 'disk']
  ]);
  for (const [query, corrected, found] of [
    ['linux kernl', 'linux kernel', 2], ['kernl', '', 1], ['linux "kernl"', '', 0], ['kernl -linux', '', 1], ['linux kernl -kaaa', 'linux kernel -kaaa', 0],
    ['apache strts', 'apache struts', 1], ['strts', 'stats', 3], ['apche strts', 'apache struts', 1],
    ['citrix desk', '', 0]
  ]) {
    const answer = await search(query);
    assert.deepEqual([answer.corrected, answer.length], [corrected, found], query);
  }
  // A filter that leaves nothing says nothing about the words.
  const low = { severity: ['LOW'] };
  assert.deepEqual([(await search('linux kernel', low)).corrected, (await search('linux kernl', low)).corrected], ['', 'linux kernel']);
});

test('the name of a vulnerability leads to it and is never taken for a typo', async t => {
  const search = await searches(t, [
    ['CVE-2021-44228', 'Log4j'], ['CVE-2026-1000', 'log4shel'], ['CVE-2026-1001', 'constructr'], ['CVE-2021-34527', 'Nightmare entry point'],
    ['CVE-2026-1002', 'A scanner for log4shell', { poc: [poc('log4shell-scan')] }]
  ]);
  assert.deepEqual([...await search('log4shell')], ['CVE-2021-44228', 'CVE-2026-1002']);
  assert.deepEqual([...await search('log4shell', { sort: 'NEWEST' })].sort(), ['CVE-2021-44228', 'CVE-2026-1002']);
  assert.deepEqual([...await search('print nightmare')], ['CVE-2021-34527']);
  assert.deepEqual([...await search('log4shell', { source: ['VULHUB'] })], []);
  assert.deepEqual([...await search('log4shell -scan')], []);
  // An excluded word is no part of a name, and a word every object knows is none.
  const [other, plain] = [await search('print -nightmare'), await search('constructor')];
  assert.deepEqual([other.corrected, other.length], ['point -nightmare', 0]);
  assert.deepEqual([plain.corrected, ...plain], ['constructr', 'CVE-2026-1001']);
});

test('filters narrow by exploitation, severity and source, also without a query', async t => {
  const search = await searches(t, [
    ['CVE-2026-1000', 'a widget'], ['CVE-2026-1001', 'a widget', { poc: [], edb: ['https://www.exploit-db.com/exploits/1'] }],
    ['CVE-2026-1002', 'a widget', { poc: ['https://github.com/advisories/GHSA-7f33-f4f5-xwgw'] }], ['CVE-2026-1003', 'a gadget', { poc: ['https://example.org/x'] }]
  ], { docs: {
    'kev.json': { 'CVE-2026-1001': ['2026-10-01', 0] }, 'nuclei.json': { 'CVE-2026-1002': { severity: 'low' } },
    'cve_metadata.json': { 'CVE-2026-1000': { cvss: [['3.1', 9.8, 'CRITICAL', 'V']] }, 'CVE-2026-1001': { cvss: [['3.1', 7.5, 'HIGH', 'V']] } }
  } });
  for (const [wanted, found] of [[{ kev: true }, ['1001']], [{ severity: ['CRITICAL'] }, ['1000']], [{ severity: ['LOW', 'HIGH'] }, ['1001', '1002']],
    [{ source: ['EDB'] }, ['1001']], [{ source: ['GHSA', 'GITHUB'] }, ['1000', '1002']], [{ source: ['REFERENCE'] }, ['1003']], [{ kev: true, source: ['GITHUB'] }, []]]) {
    assert.deepEqual((await search('', wanted)).map(cve => cve.slice(9)).sort(), found, JSON.stringify(wanted));
  }
  assert.deepEqual([...await search('widget', { source: ['REFERENCE'] })], []);
});

test('one letter is no search yet, also while a filter is on', async t => {
  const page = await visit(build(t, [['CVE-2026-1000', 'a widget'], ['CVE-2026-1001', 'a gadget'], ['CVE-2026-1002', 'a budget']],
    { docs: { 'kev.json': { 'CVE-2026-1000': ['2026-10-01', 0], 'CVE-2026-1001': ['2026-10-01', 0] } } }));
  await page.press('[data-filter="kev"]');
  for (const [query, found, address] of [['', 2, '/?kev=1'], ['w', 2, '/?kev=1'], ['x', 2, '/?kev=1'], ['wi', 1, '/?q=wi&kev=1']]) {
    await page.type(query);
    await page.clock.pass(300);
    assert.deepEqual([page.found.length, page.status.split(' ')[0], page.location.pathname + page.location.search], [found, String(found), address], query);
  }
});

test('newest goes by the day a CVE was published, or its exploit seen, and most exploits by their number', async t => {
  const search = await searches(t, [
    ['CVE-2026-9999', 'widget', { published: '2026-01-01' }], ['CVE-2026-1000', 'widget', { published: '2026-10-21', poc: ['a', 'b', 'c'].map(poc) }],
    ['CVE-2026-5000', 'widget', { published: undefined, poc_observed: '2026-10-22' }], ['CVE-2026-6000', 'widget', { published: '2026-05-05', poc: ['d', 'e'].map(poc) }]
  ]);
  assert.deepEqual([...await search('widget', { sort: 'NEWEST' })], ['CVE-2026-5000', 'CVE-2026-1000', 'CVE-2026-6000', 'CVE-2026-9999']);
  assert.deepEqual([...await search('widget', { sort: 'POCS' })].slice(0, 2), ['CVE-2026-1000', 'CVE-2026-6000']);
});

/* ---- the page ---- */

const WIDGETS = Array.from({ length: 70 }, (_, at) => [`CVE-2026-${1000 + at}`, `Widget number ${at}`]);

test('a search shows its count, its rows at once, the rest of fifty right after, and more when asked', async t => {
  const page = await visit(build(t, WIDGETS));
  assert.deepEqual([page.status, page.found, page.one('home').hidden], ['', [], false]);
  page.one('search').value = 'widget';
  page.one('search').dispatchEvent({ type: 'input', bubbles: true });
  await page.clock.pass(99);
  assert.equal(page.one('home').hidden, false);
  await page.clock.pass(1);
  assert.deepEqual([page.status, page.found.length, page.one('home').hidden], ['70 CVEs', 10, true]);
  await page.clock.pass(2000);
  assert.deepEqual([page.found.length, new Set(page.found).size], [50, 50]);
  assert.deepEqual([page.one('more').hidden, page.one('more').textContent], [false, '20 CVEs more']);
  await page.press('[data-more]');
  assert.equal(page.document.activeElement.textContent, page.found[50]);
  await page.clock.pass(2000);
  assert.deepEqual([page.found.length, page.one('more').hidden], [70, true]);
  await page.type('');
  assert.deepEqual([page.status, page.found, page.one('home').hidden], ['', [], false]);
  assert.deepEqual(page.errors, []);
});

test('who goes on to the years while rows still arrive finds them in their place', async t => {
  const page = await visit(build(t, WIDGETS));
  const shown = async () => {
    await page.clock.pass(2000);
    return [page.found.length, page.one('more').textContent];
  };
  await page.type('widget');
  await page.press('.top a[href="#years"]');
  assert.deepEqual(await shown(), [10, '60 CVEs more']);
  await page.press('[data-more]');
  await page.press('.top a[href="#years"]');
  assert.deepEqual(await shown(), [20, '50 CVEs more'], 'also when the address already says so');
  await page.press('[data-more]');
  assert.deepEqual(await shown(), [70, '0 CVEs more']);
  await page.press('.top a[href="#years"]');
  assert.deepEqual(await shown(), [70, '0 CVEs more']);
});

test('an empty search says what it looked for and whether filters narrowed it', async t => {
  const page = await visit(build(t, [['CVE-2026-1000', 'a widget'], ['CVE-2026-1001', 'a gadget']]));
  await page.type('zzzzqq');
  assert.deepEqual([page.status, page.said, page.one('sort').hidden], ['0 CVEs', 'No CVE with a public exploit for zzzzqq.', true]);
  await page.type('wdiget gadget');
  assert.deepEqual([page.status, page.said], ['0 CVEs', 'No CVE with a public exploit for wdiget gadget.']);
  await page.type('wdiget');
  await page.press('[value="VULHUB"]');
  assert.deepEqual([page.status, page.said], ['0 CVEs for widget', 'No CVE for widget matches these filters.']);
  await page.type('');
  assert.equal(page.said, 'No CVE matches these filters.');
  await page.type('wdiget');
  await page.press('[data-clear]');
  assert.deepEqual([page.status, page.found, page.document.activeElement === page.one('search')], ['1 CVE for widget', ['CVE-2026-1000'], true]);
  await page.type('<b>x</b>');
  assert.equal(page.said, 'No CVE with a public exploit for <b>x</b>.');
});

test('a search in the address stands in its field before the script, and the lists make way for it', async t => {
  const site = build(t, [['CVE-2026-1000', 'a widget', { poc: ['https://www.exploit-db.com/exploits/1'].concat(poc('x')) }], ['CVE-2026-1001', 'a widget']]);
  let first;
  const page = await visit(site, { address: '/?q=%20widget&src=reference&sort=newest',
    before: document => { first = [document.querySelector('[data-search]').value, 'waiting' in document.documentElement.dataset]; } });
  assert.deepEqual(first, ['widget', true]);
  assert.deepEqual([page.found, page.waiting, page.status], [['CVE-2026-1000'], false, '1 CVE']);
  assert.equal(page.document.querySelector('[value="REFERENCE"]').getAttribute('aria-pressed'), 'true');
  assert.equal(page.document.querySelector('[value="NEWEST"]').getAttribute('aria-pressed'), 'true');
  // Nothing to search for, nothing to wait for.
  for (const address of ['/', '/?q=x', '/?q=%20', '/?kev=0', '/?sev=bogus', '/?src=MSF,NUCLEI,EDB,VULHUB,COLLECTIONS,GITHUB,GHSA,REFERENCE']) {
    const idle = await visit(site, { address });
    assert.deepEqual([idle.waiting, idle.one('home').hidden, idle.status], [false, false, ''], address);
  }
});

test('what was typed before the script ran is what it searches for', async t => {
  const site = build(t, [['CVE-2026-1000', 'a widget'], ['CVE-2026-1001', 'a gadget']]);
  const typed = value => ({ before: document => { document.querySelector('[data-search]').value = value; } });
  assert.deepEqual((await visit(site, typed('gadget'))).found, ['CVE-2026-1001']);
  assert.deepEqual((await visit(site, { address: '/?q=widget', ...typed('gadget') })).found, ['CVE-2026-1001']);
  const emptied = await visit(site, { address: '/?q=widget', ...typed('') });
  assert.deepEqual([emptied.found, emptied.waiting, emptied.one('home').hidden], [[], false, false]);
});

test('the address follows the search', async t => {
  const page = await visit(build(t, [['CVE-2026-1000', 'a widget']]), { address: '/?fresh=1' });
  const address = () => page.location.pathname + page.location.search;
  await page.clock.pass(300);
  assert.equal(address(), '/');
  await page.type('a widget');
  await page.press('[data-filter="kev"]');
  await page.press('[value="LOW"]');
  await page.press('[value="CRITICAL"]');
  await page.press('[value="POCS"]');
  await page.clock.pass(300);
  assert.equal(address(), '/?q=a+widget&kev=1&sort=pocs&sev=CRITICAL%2CLOW');
  for (const value of ['HIGH', 'MEDIUM']) await page.press(`[value="${value}"]`);
  await page.clock.pass(300);
  assert.equal(address(), '/?q=a+widget&kev=1&sort=pocs', 'all of them is no filter');
  await page.press('[data-clear]');
  await page.type('');
  await page.clock.pass(300);
  assert.equal(address(), '/?sort=pocs');
});

test('rows stay while someone types, and go at once when a filter would drop some', async t => {
  let hold = null;
  const net = url => hold && url.includes('.bin') ? hold.then(() => undefined) : undefined;
  const page = await visit(build(t, [['CVE-2026-1000', 'a widget'], ['CVE-2026-1001', 'a gadget', { poc: ['https://example.org/x'] }]]), { net });
  await page.type('widget');
  let release;
  hold = new Promise(resolve => { release = resolve; });
  // Two words also ask for the pairs, which are not there yet.
  page.one('search').value = 'a gadget';
  page.one('search').dispatchEvent({ type: 'input', bubbles: true });
  await page.clock.pass(100);
  assert.deepEqual([page.found, page.waiting], [['CVE-2026-1000'], false]);
  await page.clock.pass(200);
  assert.deepEqual([page.found, page.status], [['CVE-2026-1000'], 'Loading']);
  await page.press('[value="GITHUB"]');
  await page.clock.pass(0);
  assert.deepEqual([page.waiting, page.status], [true, 'Loading']);
  release();
  hold = null;
  await page.settled();
  assert.deepEqual([page.said, page.waiting, page.status], ['No CVE for a gadget matches these filters.', false, '0 CVEs']);
});

test('an answer that comes late does not replace a newer one', async t => {
  let slow = null;
  const site = build(t, [['CVE-2026-1000', 'widget'], ['CVE-2026-1001', 'gadget', { poc: [], vulhub: ['https://github.com/vulhub/vulhub/tree/master/x'] }]]);
  const directory = JSON.parse(fs.readFileSync(path.join(site, 'search/index.json')));
  const from = directory.columns.source[0];
  const net = url => url.includes('.bin') && slow && page.asked.at(-1).includes(`bytes=${from}-`) ? slow.then(() => undefined) : undefined;
  const page = await visit(site, { net });
  let release;
  slow = new Promise(resolve => { release = resolve; });
  await page.type('widget');
  await page.press('[value="VULHUB"]');
  await page.press('[data-clear]');
  assert.deepEqual(page.found, ['CVE-2026-1000']);
  release();
  await page.settled();
  assert.deepEqual([page.found, page.status, page.waiting], [['CVE-2026-1000'], '1 CVE', false]);
});

test('a match is marked where it stands, whatever its letters do in lower case', async t => {
  const cases = [
    ['di', 'BİLGİ DİSK Yönetimi', ['Dİ']], ['DI', 'DİSK', ['Dİ']], ['c:', 'Visual C++ on C: or Cx', ['C', 'C']], ['İzmir', 'İzmir <Belediyesi>', ['İzmir']], ['widget', 'İİ 😀 Widget & more', ['Widget']],
    ['widget', 'A <b>Widget</b>', ['Widget']],
    // One match ends where the next begins, and the longest text wins.
    ['c++ 17', 'A C++17 parser', ['C++', '17']], ['libstdc++', 'GNU libstdc++ flaw', ['libstdc++']], ['log4j log4j-core', 'Apache log4j_core flaw', ['log4j_core']],
    ['foo-bar foobars', 'A foo-bars flaw', ['foo-bars']], ['log4j log4j++', 'A log4j++ flaw', ['log4j++']],
    ['rce', 'Remote code\nexecution', ['Remote code execution']], ['"sql injection"', 'An SQL-injection', ['SQL-injection']], ['php 2 shell', 'PHP2Shell, PHP 2 and a shell', ['PHP2Shell', 'PHP', '2', 'shell']],
    ['1.1.29', 'Widget 1.1.29 and 1129', ['1.1.29', '1129']]
  ];
  const site = build(t, cases.map(([, desc], at) => [`CVE-2026-${1000 + at}`, desc, { poc: ['https://example.org/poc'] }]));
  const page = await visit(site);
  for (const [at, [query, , marked]] of cases.entries()) {
    await page.type(query);
    const row = page.rows.find(each => each.querySelector('.result-id').textContent === `CVE-2026-${1000 + at}`);
    assert.ok(row, query);
    assert.deepEqual(page.markedIn(row.querySelector('.result-desc')), marked, query);
  }
});

test('names, titles and exploits are marked, also in rows drawn later, and facts are not', async t => {
  const page = await visit(build(t, WIDGETS.slice(0, 12).map(([cve, desc]) => [cve, desc, { title: 'The widget', published: '2026-01-01', poc: ['github', 'widget'].map(poc) }])));
  await page.type('widget');
  assert.equal(page.marked.length, 30);
  await page.clock.pass(2000);
  assert.deepEqual([page.rows.length, page.marked.length], [12, 36]);
  await page.type('github');
  assert.deepEqual([...new Set(page.marked)], ['github']);
  await page.type('2026');
  assert.ok(page.marked.length && page.marked.every(text => text === '2026'));
  assert.equal(page.marked.length, 10, 'the id of each row, not the day it was published');
  await page.type('');
});

test('a description offers its full text only where it is cut', async t => {
  const page = await visit(build(t, [['CVE-2026-1000', 'a short widget'], ['CVE-2026-1001', 'a long widget']]));
  await page.type('widget');
  const [cut, whole] = page.found.map((_, at) => page.rows[at]);
  assert.ok(cut.querySelector('[data-full]').hidden && whole.querySelector('[data-full]').hidden);
  cut.querySelector('.result-desc').tall = 90;
  page.window.dispatchEvent({ type: 'resize' });
  const button = cut.querySelector('[data-full]');
  assert.deepEqual([button.hidden, whole.querySelector('[data-full]').hidden], [false, true]);
  await page.press(button);
  assert.deepEqual([button.textContent, cut.querySelector('.result-desc').classList.contains('is-open')], ['Show less', true]);
  cut.querySelector('.result-desc').tall = 40;
  page.window.dispatchEvent({ type: 'resize' });
  assert.equal(button.hidden, false, 'an open one can be closed at any width');
  await page.press(button);
  assert.equal(button.textContent, 'Full description');
});

test('the exploits past the fifth and the references open in place, once read', async t => {
  const links = Array.from({ length: 8 }, (_, at) => poc(`widget-${at}`));
  const page = await visit(build(t, [['CVE-2026-1000', 'a widget', { poc: links }], ['CVE-2026-1001', 'a widget']], { docs: {
    'repo_meta.json': Object.fromEntries(links.map((_, at) => [`owner/widget-${at}`, [80 - at, '2026-10-20']])),
    'cve_metadata.json': { 'CVE-2026-1000': { advisories: [['https://example.org/advisory', ['Vendor Advisory']], ['https://example.org/patch', ['Patch']]] } }
  } }));
  await page.type('widget');
  const [row] = page.rows;
  const names = () => row.querySelectorAll('.poc-name a').filter(link => !link.closest('[hidden]')).map(link => link.textContent);
  assert.deepEqual(names(), [0, 1, 2, 3, 4].map(at => `owner/widget-${at}`));
  const all = row.querySelector('[data-rest]');
  assert.equal(all.textContent, 'Show all 8');
  const before = page.marked.length;
  await page.press(all);
  assert.deepEqual([names().length, all.textContent, all.getAttribute('aria-expanded'), page.document.activeElement.textContent], [8, 'Show fewer', 'true', 'owner/widget-5']);
  assert.equal(page.marked.length, before + 3);
  const reads = page.asked.length;
  await page.press(all);
  assert.deepEqual([names().length, all.textContent], [5, 'Show all 8']);
  await page.press(all);
  assert.deepEqual([names().length, page.asked.length], [8, reads]);
  const references = row.querySelector('[data-references]');
  assert.equal(references.textContent, '2 references');
  await page.press(references);
  assert.deepEqual(row.querySelectorAll('.cve-links a').map(link => link.href), ['https://example.org/advisory', 'https://example.org/patch']);
  assert.equal(page.asked.at(-1), 'https://pocindex.io/CVE-2026-1000');
  assert.equal(page.rows[1].querySelector('[data-references]'), null);
});

test('what cannot be opened in place is a click away on the page of the CVE', async t => {
  let broken = false;
  const page = await visit(build(t, [['CVE-2026-1000', 'a widget', { poc: Array.from({ length: 8 }, (_, at) => poc(`w${at}`)) }]]), { net: () => broken ? new Response('', { status: 500 }) : undefined });
  await page.type('widget');
  broken = true;
  await page.press('[data-rest]');
  assert.equal(page.location.href, 'https://pocindex.io/CVE-2026-1000');
});

test('a search that cannot be read says so, and is tried again with the next reason to hope', async t => {
  const site = build(t, [['CVE-2026-1000', 'a widget'], ['CVE-2026-1001', 'a gadget']]);
  for (const [name, reason] of [['index.json', page => page.window.dispatchEvent({ type: 'online' })], ['.bin', page => page.document.dispatchEvent({ type: 'visibilitychange' })],
    ['index.json', page => page.window.dispatchEvent({ type: 'focus' })], ['.bin', page => page.type('gadget')]]) {
    let broken = true;
    const page = await visit(site, { address: '/?q=widget', net: url => broken && url.includes(name) ? new Response('', { status: 503 }) : undefined });
    assert.deepEqual([page.status, page.said, page.waiting, page.one('home').hidden], ['Not available', 'The search could not be loaded. Every CVE is listed by year below.', false, true], name);
    broken = false;
    await reason(page);
    await page.settled();
    assert.deepEqual([page.found.length, page.status], [1, '1 CVE'], name);
  }
  const quiet = await visit(site, { net: url => url.includes('index.json') ? new Response('', { status: 503 }) : undefined });
  assert.deepEqual([quiet.status, quiet.one('home').hidden], ['', false], 'nobody has searched yet');
});

test('a read that never ends is given up after twenty seconds and made again', async t => {
  let stall = true;
  const page = await visit(build(t, [['CVE-2026-1000', 'a widget']]), { net: (url, { signal }) => stall && url.includes('.bin')
    ? new Promise((_, refuse) => signal.addEventListener('abort', () => refuse(signal.reason))) : undefined });
  page.one('search').value = 'widget';
  page.one('search').dispatchEvent({ type: 'input', bubbles: true });
  await page.clock.pass(100);
  await page.clock.pass(19800);
  assert.equal(page.status, 'Loading');
  await page.clock.pass(300);
  assert.equal(page.status, 'Not available');
  stall = false;
  page.window.dispatchEvent({ type: 'online' });
  await page.settled();
  assert.deepEqual(page.found, ['CVE-2026-1000']);
});

test('pieces lie in many files, and only what was asked for is taken for a piece', async t => {
  const site = build(t, WIDGETS, { file: 3000 });
  const files = fs.readdirSync(path.join(site, 'search', JSON.parse(fs.readFileSync(path.join(site, 'search/index.json'))).version));
  assert.ok(files.length > 2, `${files.length} files`);
  const page = await visit(site);
  await page.type('widget 69');
  assert.deepEqual([page.found[0], page.errors], ['CVE-2026-1069', []]);
  // Another range, a short one, and a page in place of the file are all refused.
  for (const wrong of [bytes => [bytes.subarray(1), 1], bytes => [bytes.subarray(0, -1), 0], () => [Buffer.from('<html>'), 0]]) {
    const odd = await visit(site, { address: '/?q=widget', net: (url, { headers }) => {
      const [, start, end] = /bytes=(\d+)-(\d+)/.exec(headers?.Range) || [];
      if (!start) return undefined;
      const [bytes, shift] = wrong(fs.readFileSync(path.join(site, url)).subarray(+start, +end + 1));
      return new Response(bytes, { status: 206, headers: { 'Content-Range': `bytes ${+start + shift}-${end}/9999` } });
    } });
    assert.equal(odd.status, 'Not available');
  }
});

test('a server without ranges sends each file once', async t => {
  const page = await visit(build(t, WIDGETS), { ranges: false, address: '/?q=widget%20number' });
  await page.clock.pass(2000);
  assert.deepEqual([page.status, page.found.length], ['70 CVEs', 50]);
  await page.type('number 7');
  const whole = page.asked.filter(each => each.includes('.bin'));
  assert.ok(whole.length <= 4, whole.join('\n'));
  assert.deepEqual(page.errors, []);
});

test('rows that did not come are left to the button', async t => {
  let broken = false;
  const page = await visit(build(t, WIDGETS), { net: url => broken && url.includes('.bin') ? new Response('', { status: 503 }) : undefined });
  const shown = () => [page.found.length, page.status, page.one('more').hidden ? '' : page.one('more').textContent];
  await page.type('widget');
  broken = true;
  await page.clock.pass(60000);
  assert.deepEqual(shown(), [10, '70 CVEs', '60 CVEs more']);
  await page.press('[data-more]');
  await page.clock.pass(60000);
  assert.deepEqual(shown(), [10, 'Not available', '60 CVEs more'], 'who asked is told');
  broken = false;
  await page.press('[data-more]');
  assert.equal(page.document.activeElement.textContent, page.found[10]);
  await page.clock.pass(2000);
  assert.deepEqual(shown(), [60, '70 CVEs', '10 CVEs more']);
});

test('a press on the button while rows are on their way moves the focus to the next of them', async t => {
  let answer = () => undefined, release;
  const page = await visit(build(t, WIDGETS), { net: url => url.includes('.bin') ? answer() : undefined });
  await page.type('widget');
  const held = new Promise(resolve => { release = resolve; });
  answer = () => held;
  await page.clock.pass(160);
  const reads = page.asked.length;
  await page.press('[data-more]');
  assert.deepEqual([page.found.length, page.asked.length], [10, reads]);
  answer = () => undefined;
  release();
  await page.settled();
  assert.equal(page.document.activeElement.textContent, page.found[10]);
  await page.clock.pass(2000);
  assert.deepEqual([page.found.length, page.document.activeElement.textContent], [70, page.found[10]]);
});

test('a search that another one follows draws no more rows, not even those on their way', async t => {
  let answer = () => undefined, release;
  const page = await visit(build(t, WIDGETS), { net: url => url.includes('.bin') ? answer() : undefined });
  const never = () => new Promise(() => {});
  await page.type('widget');
  await page.clock.pass(160);
  const first = new Promise(resolve => { release = resolve; });
  answer = () => first;
  await page.clock.pass(160);
  answer = never;
  await page.type('widget number');
  const reads = page.asked.length;
  release();
  await page.clock.pass(5000);
  assert.deepEqual([page.found.length, page.asked.length], [20, reads]);
});

/** The same site a build later. */
function rebuilt(t, entries, options) {
  return build(t, entries, { built: '2026-10-21T14:00:00+00:00', ...options });
}
const feed = (built, ...rows) => ({ generated: built, total_cves: 2, with_pocs: 2, items: [],
  landed: rows.map(cve => ({ cve, page: `/${cve}`, title: `About ${cve}`, url: poc(cve), released: '2026-10-21T11:00:00Z' })) });

test('after a deployment a search goes on with the newer build, and the page follows', async t => {
  const entries = [['CVE-2026-1000', 'a widget'], ['CVE-2026-1001', 'a gadget']];
  const page = await visit(build(t, entries, { docs: { 'trending_poc.json': feed(BUILT, 'CVE-2026-1000') } }), { address: '/?q=widget' });
  assert.deepEqual(page.found, ['CVE-2026-1000']);
  const added = [...entries, ['CVE-2026-2000', 'a gadget and a widget']];
  page.reading.site = rebuilt(t, added, { docs: { 'trending_poc.json': { ...feed('2026-10-21T14:00:00+00:00', 'CVE-2026-2000'), total_cves: 3, with_pocs: 3 } } });
  // The pairs were not read yet, and their old file is gone.
  await page.type('a gadget');
  assert.deepEqual([page.found.sort(), page.status, page.errors], [['CVE-2026-1001', 'CVE-2026-2000'], '2 CVEs', []]);
  assert.equal(page.document.querySelector('[data-fresh="count"]').textContent, '3');
  assert.match(page.document.querySelector('[data-rows-of="landed"]').textContent, /About CVE-2026-2000/);
  assert.equal(page.one('refreshed').dataset.built, '2026-10-21T14:00:00+00:00');
});

test('a list that a newer build overtakes stays as it is, and goes on with the newer one', async t => {
  const page = await visit(build(t, WIDGETS));
  await page.type('widget');
  await page.clock.pass(2000);
  const rows = [...page.rows];
  page.reading.site = rebuilt(t, [['CVE-2026-2000', 'Widget of today'], ...WIDGETS]);
  await page.clock.pass(6 * 60000);
  assert.equal(page.one('refreshed').dataset.built, '2026-10-21T14:00:00+00:00');
  assert.ok(page.rows.length === 50 && page.rows.every((row, at) => row === rows[at]), 'the same rows');
  await page.press('[data-more]');
  assert.deepEqual([page.found.length, page.found[0], page.status], [50, 'CVE-2026-2000', '71 CVEs']);
  await page.clock.pass(2000);
  assert.deepEqual([page.found.length, new Set(page.found).size, page.document.activeElement.textContent], [71, 71, page.found[50]]);
  await page.type('widget today');
  assert.deepEqual([page.found, page.errors], [['CVE-2026-2000'], []]);
});

test('rows of an older build stay when the newer one cannot be searched', async t => {
  let broken = false;
  const page = await visit(build(t, WIDGETS), { net: url => broken && url.includes('.bin') && fs.existsSync(path.join(page.reading.site, url)) ? new Response('', { status: 503 }) : undefined });
  await page.type('widget');
  await page.clock.pass(2000);
  page.reading.site = rebuilt(t, [['CVE-2026-2000', 'Widget of today'], ...WIDGETS]);
  broken = true;
  await page.press('[data-more]');
  await page.clock.pass(60000);
  assert.deepEqual([page.found.length, page.status, page.one('more').textContent, page.one('more').hidden], [50, 'Not available', '20 CVEs more', false]);
  broken = false;
  await page.press('[data-more]');
  await page.clock.pass(2000);
  assert.deepEqual([page.found.length, page.status], [71, '71 CVEs']);
});

test('what a row of an older build cannot open any more is on the page of its CVE', async t => {
  const many = { poc: Array.from({ length: 8 }, (_, at) => poc(`gadget-${at}`)) };
  const page = await visit(build(t, [['CVE-2026-1000', 'a widget', many]]), { address: '/?q=widget' });
  page.reading.site = rebuilt(t, [['CVE-2026-1000', 'a widget', many], ['CVE-2026-2000', 'another widget']]);
  await page.press('[data-rest]');
  assert.match(String(page.location.href), /\/CVE-2026-1000$/);
});

test('what opens late does nothing once the reader has gone on', async t => {
  const refs = { 'cve_metadata.json': { 'CVE-2026-1000': { advisories: [['https://example.org/advisory', ['Vendor Advisory']]] } } };
  const many = { poc: Array.from({ length: 8 }, (_, at) => poc(`gadget-${at}`)) };
  const site = build(t, [['CVE-2026-1000', 'a widget', many], ['CVE-2026-1001', 'a gadget']], { docs: refs });
  const ways = [page => page.type('gadget'), page => page.type(''), page => page.press('[data-filter="kev"]')];
  for (const button of ['[data-references]', '[data-rest]']) for (const goOn of ways) for (const fails of [true, false]) {
    let answer = null, wait = false;
    const page = await visit(site, { address: '/?q=widget', net: () => wait ? new Promise((resolve, reject) => { answer = fails ? () => reject(new Error('Too late')) : () => resolve(undefined); }) : undefined });
    wait = true;
    const pressed = page.press(button);
    await page.settled();
    wait = false;
    const field = page.one('search');
    field.focus();
    await goOn(page);
    await page.clock.pass(400);
    const before = [page.found.join(), page.location.href, page.document.activeElement];
    answer();
    await pressed;
    await page.settled();
    assert.deepEqual([page.found.join(), page.location.href, page.document.activeElement], before, `${button} ${goOn} ${fails}`);
    assert.deepEqual(page.errors, []);
  }
});

test('two searches that both find the old files gone both come to an end', async t => {
  const entries = [['CVE-2026-1000', 'a widget'], ['CVE-2026-1001', 'one gadget']];
  let release = null, held = null;
  const page = await visit(build(t, entries), { net: url => held && url.startsWith('/search/index.json?') ? held.then(() => undefined) : undefined });
  page.reading.site = rebuilt(t, [...entries, ['CVE-2026-2000', 'one gadget and a widget']]);
  held = new Promise(resolve => { release = resolve; });
  await page.type('a widget');
  await page.type('one gadget');
  assert.deepEqual(page.found, []);
  release();
  await page.settled();
  assert.deepEqual([page.found.sort(), page.status, page.errors], [['CVE-2026-1001', 'CVE-2026-2000'], '2 CVEs', []]);
});

test('an open page takes over a newer build with everything on it', async t => {
  const entries = [['CVE-2026-1000', 'a widget'], ['CVE-2026-1001', 'a gadget']];
  const page = await visit(build(t, entries, { docs: { 'trending_poc.json': feed(BUILT, 'CVE-2026-1000', 'CVE-2026-1001') } }), { address: '/?q=widget' });
  const minutes = count => page.clock.pass(count * 60000);
  const lists = () => page.document.querySelector('[data-rows-of="landed"]').textContent.match(/About CVE-2026-\d+/g).join();
  page.reading.site = rebuilt(t, [...entries, ['CVE-2026-2000', 'another widget']], { docs: { 'trending_poc.json': { ...feed('2026-10-21T14:00:00+00:00', 'CVE-2026-2000', 'CVE-2026-1001'), total_cves: 3, with_pocs: 3 } } });
  const link = page.document.querySelectorAll('[data-rows-of="landed"] .entry')[1];
  link.focus();
  await minutes(4);
  assert.deepEqual([page.found, lists()], [['CVE-2026-1000'], 'About CVE-2026-1000,About CVE-2026-1001']);
  await minutes(1);
  assert.deepEqual([page.found, lists()], [['CVE-2026-1000'], 'About CVE-2026-2000,About CVE-2026-1001']);
  assert.notEqual(page.document.activeElement, link);
  assert.equal(page.document.activeElement.getAttribute('href'), '/CVE-2026-1001', 'the focus stays on the same link');
  // Nothing new: one small file is read, and nothing changes.
  const reads = page.asked.length;
  await minutes(5);
  assert.deepEqual(page.asked.slice(reads).map(url => url.split('?')[0]), ['/search/index.json']);
  page.document.hidden = true;
  await minutes(30);
  assert.equal(page.asked.length, reads + 1, 'a hidden page asks for nothing');
  await page.type('another widget');
  assert.deepEqual([page.found, page.errors], [['CVE-2026-2000'], []], 'the next search is of the newer build');
});

test('a homepage and an index of different builds are not mixed', async t => {
  const entries = [['CVE-2026-1000', 'a widget']];
  const old = build(t, entries), next = rebuilt(t, [...entries, ['CVE-2026-2000', 'a widget']]);
  const page = await visit(old, { address: '/?q=widget', net: url => url.startsWith('/?fresh=') ? new Response(fs.readFileSync(path.join(old, 'index.html'))) : undefined });
  page.reading.site = next;
  await page.clock.pass(5 * 60000);
  assert.deepEqual([page.found, page.one('refreshed').dataset.built], [['CVE-2026-1000'], BUILT]);
  // The same index with a newer list changes the list alone.
  const same = await visit(old, { address: '/?q=widget' });
  same.reading.site = rebuilt(t, entries);
  const [row] = same.rows;
  await same.clock.pass(5 * 60000);
  assert.deepEqual([same.one('refreshed').dataset.built, same.rows[0] === row], ['2026-10-21T14:00:00+00:00', true]);
});

test('both lists are on the page, and a switch shows one of them', async t => {
  const page = await visit(build(t, [['CVE-2026-1000', 'a widget']]));
  const shown = () => page.document.querySelectorAll('[data-rows-of]').filter(each => !each.hidden).map(each => each.dataset.rowsOf).join();
  const pressed = () => page.document.querySelectorAll('[data-list]').map(each => each.getAttribute('aria-pressed')).join();
  assert.deepEqual([shown(), pressed()], ['landed', 'true,false']);
  await page.press('[data-list="trending"]');
  assert.deepEqual([shown(), pressed()], ['trending', 'false,true']);
  await page.press('.switch');
  assert.equal(shown(), 'trending');
});

test('typing anywhere types into the search field', async t => {
  const site = build(t, [['CVE-2026-1000', 'a widget']]);
  const page = await visit(site);
  const field = page.one('search');
  const key = (name, more = {}) => {
    const event = { type: 'keydown', key: name, ...more };
    page.document.dispatchEvent(event);
    return [page.document.activeElement === field, !!event.defaultPrevented];
  };
  assert.deepEqual([key('a', { metaKey: true }), key('Tab'), key('ArrowDown')], [[false, false], [false, false], [false, false]]);
  assert.deepEqual(key('w'), [true, false]);
  field.blur();
  assert.deepEqual(key('/'), [true, true], 'a slash is the way there, not a letter');
  page.document.querySelector('[value="MSF"]').focus();
  assert.deepEqual(key(' '), [false, false], 'a button keeps its keys');
  await page.type('widget');
  field.focus();
  key('Escape');
  await page.settled();
  assert.deepEqual([field.value, page.document.activeElement === field, page.one('home').hidden], ['', false, false]);
  for (const [options, taken] of [[{ wide: true }, true], [{ wide: false }, false], [{ wide: true, before: document => document.querySelector('.shade').focus() }, false]]) {
    const other = await visit(site, options);
    assert.equal(other.document.activeElement === other.one('search'), taken);
  }
});

test('an older page is read again past the caches, once', async t => {
  const site = build(t, [['CVE-2026-1000', 'a widget']]);
  const older = fs.readFileSync(path.join(site, 'index.html'), 'utf8').replace('<div data-rows></div>', '');
  for (const [address, to, status] of [['/?q=widget', /^https:\/\/pocindex\.io\/\?q=widget&fresh=\d+$/, ''], ['/?q=widget&fresh=1', /^$/, 'Not available']]) {
    const page = await visit(site, { address, page: older, kind: 'later' });
    let went = '';
    page.location.replace = where => { went = String(where); };
    assert.throws(page.run, /belongs to a newer page/);
    assert.match(went, to);
    assert.equal(page.status, status);
  }
});
