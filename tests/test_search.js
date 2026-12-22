'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');
const { MessageChannel } = require('node:worker_threads');
const { createHash, webcrypto } = require('node:crypto');

const script = fs.readFileSync(path.join(__dirname, '../docs/logic.js'), 'utf8');

/** What the line under the filters says to a reader: nothing unless it is shown. */
function notice(elements) {
  const line = elements.get('[data-notices]');
  return line.hidden === false ? line.textContent : '';
}

function startPage(t, { search = '', trending, kev = {}, repositories = {}, archives = {},
                        indexError = false, cvssError = false, archivesError = false, entries,
                        staticBuild = {}, fileBodies = null, clock = null, fetchImpl = null, wide = false, focused = null }) {
  const elements = new Map();
  const calls = [];
  const documentEvents = new Map();
  const windowEvents = new Map();
  const body = {};
  const document = {
    hidden: false, body, activeElement: focused || body,
    addEventListener(name, callback) { documentEvents.set(name, callback); },
    querySelectorAll: () => [],
    querySelector(selector) {
      if (!elements.has(selector)) elements.set(selector, {
        value: '',
        disabled: selector === '[data-filter-kev]',
        textContent: selector === '[data-refreshed]' ? 'index built 2026-10-05 10:00 UTC'
          : selector === '[data-stat-kev]' ? '7'
            : selector === '[data-stat-pocs]' ? String(trending?.with_pocs ??
              fileBodies?.['/trending_poc.json']?.with_pocs ?? entries?.length ?? 1) : '',
        innerHTML: selector === '[data-trend-rows]' ? '<a href="/CVE-2026-1234">Prerendered PoC</a>' : '',
        addEventListener(name, callback) { (this.events ||= {})[name] = callback; }, setAttribute() {},
        focus() { document.activeElement = this; },
        getAttribute(name) {
          return selector === '[data-refreshed]' ? staticBuild[name] ?? null : null;
        },
        querySelectorAll: () => []
      });
      return elements.get(selector);
    }
  };
  const context = vm.createContext({
    console: { warn() {} }, document, performance, MessageChannel, URLSearchParams, URL,
    crypto: webcrypto, TextDecoder, AbortController,
    location: { pathname: '/', search },
    window: { matchMedia: query => ({ matches: wide && query === '(min-width: 900px)' }),
      addEventListener(name, callback) { windowEvents.set(name, callback); } },
    setTimeout: clock ? clock.setTimeout.bind(clock) : () => {},
    clearTimeout: clock ? clock.clearTimeout.bind(clock) : () => {},
    async fetch(url) {
      calls.push(url);
      if (fetchImpl) return fetchImpl(url);
      const file = url.split('?')[0];
      if (fileBodies && Object.hasOwn(fileBodies, file)) return byteResponse(fileBodies[file]);
      if (url === '/CVE_list.json' && indexError) throw new Error('Index unavailable');
      if (url === '/cvss.json' && cvssError) throw new Error('CVSS unavailable');
      if (url === '/archives.json' && archivesError) throw new Error('Archive index unavailable');
      const data = url === '/trending_poc.json' ? await trending
        : url === '/kev.json' ? await kev
        : url === '/repo_meta.json' ? await repositories
        : url === '/archives.json' ? await archives
        : url === '/CVE_list.json' ? entries || [{ cve: 'CVE-2026-1234', desc: 'widget', poc: ['https://github.com/owner/poc'] }]
          : {};
      return { ok: true, json: async () => data };
    }
  });
  if (clock) {
    context.clockNow = () => clock.now;
    vm.runInContext('Date.now = () => clockNow()', context);
  }
  vm.runInContext(script, context);
  t.after(() => vm.runInContext('yieldPort.port1.close(); yieldPort.port2.close();', context));
  return { elements, calls, context, documentEvents, windowEvents, document };
}

function byteResponse(value) {
  const bytes = Buffer.isBuffer(value) ? value : Buffer.from(JSON.stringify(value));
  return { ok: true, json: async () => JSON.parse(bytes.toString()),
    arrayBuffer: async () => Uint8Array.from(bytes).buffer };
}

function digest(value) {
  const bytes = Buffer.isBuffer(value) ? value : Buffer.from(JSON.stringify(value));
  return createHash('sha256').update(bytes).digest('hex');
}

function fakeClock(now) {
  let nextId = 0;
  const tasks = new Map();
  return {
    now,
    setTimeout(callback, delay) {
      const id = ++nextId;
      tasks.set(id, { callback, due: this.now + delay });
      return id;
    },
    clearTimeout(id) { tasks.delete(id); },
    advance(ms) {
      this.now += ms;
      const due = [...tasks].filter(([, task]) => task.due <= this.now);
      for (const [id, task] of due) { tasks.delete(id); task.callback(); }
    }
  };
}

function publication(generated, entries, changes = {}) {
  const bodies = {
    '/CVE_list.json': entries,
    '/repo_meta.json': {}, '/cvss.json': {}, '/advisories.json': {},
    '/nuclei.json': {}, '/kev.json': {}, '/epss.json': {}, '/archives.json': {},
    ...changes
  };
  const files = Object.fromEntries(Object.entries(bodies).map(([name, value]) =>
    [name.slice(1), digest(value)]));
  const feed = { generated, total_cves: entries.length, with_pocs: entries.length,
    items: [], landed: [], files };
  bodies['/trending_poc.json'] = feed;
  return { feed, bodies, staticBuild: {
    'data-generated': generated, 'data-full-refresh': '',
    'data-files': JSON.stringify(files), 'data-feed-digest': digest(feed)
  } };
}

async function until(context, expression) {
  const deadline = Date.now() + 3000;
  while (Date.now() < deadline) {
    if (vm.runInContext(expression, context)) return;
    await new Promise(setImmediate);
  }
  throw new Error(`Timed out waiting for ${expression}`);
}

async function within(promise, milliseconds = 2000) {
  let timer;
  try {
    return await Promise.race([promise, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error('Operation did not settle')), milliseconds);
    })]);
  } finally {
    clearTimeout(timer);
  }
}

/** The CVEs a results view lists, in order. */
const resultIds = html => [...html.matchAll(/class="result-id"><a href="\/([^"]+)"/g)].map(match => match[1]);
/** The exploits it lists, without the references some rows unfold. */
const exploits = html => [...html.replace(/<div class="result-refs">[^]*?<\/div><\/div>/g, '')
  .matchAll(/<div class="poc-row"><span class="poc-name"><a href="([^"]+)"/g)].map(match => match[1]);

async function searchFixture(t, entries, options = {}) {
  const { context } = startPage(t, { entries, trending: new Promise(() => {}), ...options });
  while (!vm.runInContext('wordIndex.ready', context)) await new Promise(setImmediate);
  return (query, scan = false) => {
    context.query = query;
    return Array.from(vm.runInContext(`runSearch(query, ${scan})`, context), row => row.cve);
  };
}

// A source file saved at a pinned commit, as archives.json lists it under its page.
const COMMIT = '0123456789abcdef0123456789abcdef01234567';
const rawFile = (path, repository = 'owner/poc', commit = COMMIT) =>
  `https://raw.githubusercontent.com/${repository}/${commit}/${path}`;
const savedFile = (original, stamp = '20261022161013') =>
  ({ original, url: `https://web.archive.org/web/${stamp}/${original}`, timestamp: stamp });

test('repository name prefixes beat incidental prose without joining numbered filenames', async t => {
  const search = await searchFixture(t, [
    { cve: 'CVE-2004-0660', desc: 'XSS in (1) show_archives.php, (2) show_news.php', edb: ['https://www.exploit-db.com/exploits/24238'] },
    { cve: 'CVE-2026-109618', desc: 'RCE via OOM corruption', poc: ['https://github.com/researcher/php2shell-poc'] },
    { cve: 'CVE-2026-1000', desc: 'A report mentions php2shell in passing.', poc: ['https://github.com/researcher/unrelated'] },
    { cve: 'CVE-2026-2000', desc: 'Unrelated', poc: ['https://github.com/myphp2shell/unrelated'] }
  ]);
  for (const query of ['php2sh', 'php2shell']) {
    assert.deepEqual(search(query), ['CVE-2026-109618', 'CVE-2026-1000']);
    assert.deepEqual(search(query), search(query, true));
  }
});

test('separator variants have complete indexed results even when more than five records match', async t => {
  const entries = Array.from({ length: 8 }, (_, i) => ({ cve: `CVE-2026-${1000 + i}`,
    desc: `${i < 6 ? 'PANOS' : 'PAN-OS'} vulnerability`, poc: [`https://github.com/owner/poc-${i}`] }));
  entries.push({ cve: 'CVE-2026-2000', desc: 'Pending details', poc: ['https://github.com/owner/lab-pan_os-poc'] });
  const search = await searchFixture(t, entries);
  for (const query of ['panos', 'pan-os', 'pan_os', 'pan.os']) {
    assert.equal(search(query).length, 9);
    assert.deepEqual(search(query), search(query, true));
    assert.deepEqual(search(query), search('panos'));
  }
});

test('an exact CVE beats a longer numeric prefix and supports pasted identifier spellings', async t => {
  const entries = ['CVE-2026-1234', 'CVE-2026-12345', 'CVE-2026-9876'].map(cve => ({
    cve, desc: 'Related issue CVE-2026-1234', poc: ['https://github.com/owner/CVE-2026-1234']
  }));
  const search = await searchFixture(t, entries, { kev: { 'CVE-2026-12345': ['2026-10-21', false] } });
  for (const query of ['CVE-2026-1234', 'cve20261234', 'CVE 2026 1234', 'cve_2026_1234']) {
    assert.equal(search(query)[0], 'CVE-2026-1234');
    assert.deepEqual(search(query), search(query, true));
  }
});

test('multiword identifier names outrank scattered terms and respect exclusions', async t => {
  const search = await searchFixture(t, [
    { cve: 'CVE-2026-1000', desc: 'PHP 2 allows users to execute shell commands', poc: ['https://github.com/owner/unrelated'] },
    { cve: 'CVE-2026-109618', desc: 'RCE via OOM corruption', poc: ['https://github.com/owner/php2shell-poc'] },
    { cve: 'CVE-2026-109619', desc: 'RCE via stale global state', poc: ['https://github.com/owner/lab-php-2-shell'] }
  ]);
  assert.deepEqual(new Set(search('php 2 shell').slice(0, 2)), new Set(['CVE-2026-109618', 'CVE-2026-109619']));
  assert.deepEqual(search('php 2 shell'), search('php 2 shell', true));
  assert.deepEqual(search('php 2 shell -oom'), ['CVE-2026-109619', 'CVE-2026-1000']);
  assert.deepEqual(search('php 2 shell -"stale global"'), ['CVE-2026-109618', 'CVE-2026-1000']);
  assert.deepEqual(search('"php 2 shell"'), ['CVE-2026-109619']);
});

test('repository and file names outrank matching owners and GitHub routing segments', async t => {
  const search = await searchFixture(t, [
    { cve: 'CVE-2026-1000', desc: 'Pending details', poc: ['https://github.com/owner/project/blob/main/issue.py'] },
    { cve: 'CVE-2026-2000', desc: 'An issue in the main component', poc: ['https://github.com/owner/unrelated'] },
    { cve: 'CVE-2026-3000', desc: 'Pending details', poc: ['https://github.com/owner/main-poc'] },
    { cve: 'CVE-2026-4000', desc: 'Pending details', poc: ['https://github.com/owner/project/blob/ref/main.py'] },
    { cve: 'CVE-2026-5000', desc: 'Pending details', poc: ['https://github.com/main/unrelated'] }
  ]);
  assert.deepEqual(new Set(search('main').slice(0, 2)), new Set(['CVE-2026-3000', 'CVE-2026-4000']));
  assert.equal(search('main')[2], 'CVE-2026-2000');
  assert.deepEqual(search('main'), search('main', true));
});

test('collection routing and category folders stay searchable without outranking the subject', async t => {
  const search = await searchFixture(t, [
    { cve: 'CVE-2026-1000', desc: 'Pending details', nuclei: ['https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2026/example.yaml'] },
    { cve: 'CVE-2026-2000', desc: 'HTTP request smuggling', poc: ['https://github.com/owner/poc'] },
    { cve: 'CVE-2026-3000', desc: 'Pending details', nuclei: ['https://github.com/projectdiscovery/nuclei-templates/blob/main/misc/http-smuggling.yaml'] }
  ]);
  assert.deepEqual(search('http'), ['CVE-2026-3000', 'CVE-2026-2000', 'CVE-2026-1000']);
  assert.deepEqual(search('http'), search('http', true));
  assert.equal(search('nuclei').length, 2);
});

test('aliases, phrases, negatives, named vulnerabilities and typo correction remain usable', async t => {
  const search = await searchFixture(t, [
    { cve: 'CVE-2026-1000', desc: 'WordPress SQL injection', poc: ['https://github.com/owner/wp-poc'] },
    { cve: 'CVE-2026-2000', desc: 'Widget SQL injection', poc: ['https://github.com/owner/widget-poc'] },
    { cve: 'CVE-2026-3000', desc: 'SQL database error with command injection', poc: ['https://github.com/owner/mixed'] },
    { cve: 'CVE-2021-44228', desc: 'Apache Log4j remote code execution', poc: ['https://github.com/owner/log4j-poc'] }
  ]);
  assert.deepEqual(search('"sql injection" -wordpress'), ['CVE-2026-2000']);
  assert.deepEqual(new Set(search('sqli')), new Set(['CVE-2026-1000', 'CVE-2026-2000']));
  assert.deepEqual(search('rce'), ['CVE-2021-44228']);
  assert.deepEqual(search('wordprss'), ['CVE-2026-1000']);
  for (const query of ['"sql injection" -wordpress', 'sqli', 'rce', 'log4shell', 'log-4j']) {
    assert.deepEqual(search(query), search(query, true));
  }
});

test('homepage relative ages advance without refreshing or changing the active search', async t => {
  const { context } = startPage(t, { trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  vm.runInContext("state.query = 'php2shell'; Date.now = () => Date.parse('2026-10-21T20:00:00Z')", context);
  let writes = 0, markup = '';
  const cell = { getAttribute: () => '2026-10-21T19:00:00Z',
    get outerHTML() { return markup; }, set outerHTML(value) { markup = value; writes++; } };
  context.document.querySelectorAll = selector => selector === 'time.trend-age' ? [cell] : [];
  vm.runInContext('refreshTrendAges()', context);
  assert.match(cell.outerHTML, />1 hour ago<\/time>/);
  vm.runInContext('refreshTrendAges()', context);
  assert.equal(writes, 1);
  vm.runInContext("Date.now = () => Date.parse('2026-10-21T21:00:00Z'); refreshTrendAges()", context);
  assert.match(cell.outerHTML, />2 hours ago<\/time>/);
  assert.equal(vm.runInContext('state.query', context), 'php2shell');
});

test('pending CVEs are searchable by identifier and PoC name without NVD metadata', async t => {
  const entries = ['CVE-2026-109618', 'CVE-2026-109619'].map(cve => ({
    cve, desc: 'Official CVE details are pending.', metadata_pending: true,
    poc: ['https://github.com/example/php2shell-poc']
  }));
  for (const query of ['CVE-2026-109618', 'CVE-2026-109619', 'php2shell']) {
    const { elements } = startPage(t, { search: `?q=${query}`, entries, trending: new Promise(() => {}) });
    await new Promise(setImmediate);
    const html = elements.get('[data-results]').innerHTML;
    assert.match(html, /Official CVE details are pending\./);
    assert.match(html, /https:\/\/github.com\/example\/php2shell-poc/);
    assert.match(html, new RegExp(query === 'php2shell' ? 'CVE-2026-109618' : query));
  }
});

test('repository security advisories have GHSA filtering without repository stars or dates', async t => {
  const { context } = startPage(t, { trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  const url = 'https://github.com/vendor/project/security/advisories/GHSA-1234';
  vm.runInContext('repoMeta = { "vendor/project": [5000, "2026-10-06"] };', context);
  const row = vm.runInContext(`pocRow(${JSON.stringify(url)})`, context);
  assert.match(row, /GHSA-1234/);
  assert.doesNotMatch(row, /★|5\.0k/);
  assert.equal(vm.runInContext(`entrySources({poc: [${JSON.stringify(url)}]}).has('GHSA')`, context), true);
  assert.equal(vm.runInContext(`repoFromUrl(${JSON.stringify(url)})`, context), null);
});

test('repository and artifact rows distinguish zero, missing metadata and non-repository links', async t => {
  const { context } = startPage(t, { trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  vm.runInContext('repoMeta = { "owner/poc": [0, "2026-10-21"], "owner/starred": [1250, "2026-10-21"] };', context);
  assert.match(vm.runInContext("pocRow('https://github.com/owner/starred')", context),
    /<span class="poc-stars" title="Repository stars: owner\/starred">1\.3k <span class="star">★<\/span><\/span>/);
  for (const suffix of ['', '/blob/main/reproduce.py']) {
    const row = vm.runInContext(`pocRow('https://github.com/Owner/PoC${suffix}', true)`, context);
    // Nobody starred it, which is known; the list only prints stars there are.
    assert.match(row, /<span class="poc-stars" title="Repository stars: owner\/poc"><\/span>/);
    assert.match(row, /Repository last push: 2026-10-21 UTC/);
  }
  const missing = vm.runInContext("pocRow('https://github.com/owner/missing')", context);
  assert.doesNotMatch(missing, /poc-stars|poc-age|★/);
  const external = vm.runInContext("trendRow({url:'https://www.exploit-db.com/exploits/12345', stars:5000, artifact:true}, true)", context);
  assert.match(external, /<span class="trend-stars"><\/span>/);
  assert.doesNotMatch(external, /★|5\.0k/);
  const today = new Date().toISOString().slice(0, 10);
  vm.runInContext(`repoMeta['owner/poc'][1] = '${today}'`, context);
  assert.match(vm.runInContext("repositoryCells('https://github.com/owner/poc')", context), />today<\/span>/);
});

test('ordinary pinned PoCs retain repository styling and nofollow while showing distinct files', async t => {
  const { context } = startPage(t, { trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  const root = 'https://github.com/Owner/PoC';
  const revision = 'a'.repeat(40);
  const first = `${root}/blob/${revision}/exploit/first.py`;
  const second = `${root}/blob/${revision}/exploit/second.py`;
  const links = vm.runInContext(`entryLinks({ poc: ${JSON.stringify([first, second])} })`, context);
  assert.deepEqual(Array.from(links), [first, second]);
  for (const [url, path] of [[first, 'first.py'], [second, 'second.py']]) {
    const row = vm.runInContext(`pocRow(${JSON.stringify(url)})`, context);
    assert.doesNotMatch(row, /class="poc-tag/);
    assert.match(row, /rel="nofollow noopener"/);
    assert.match(row, new RegExp(`PoC/exploit/${path.replace('.', '\\.')}`));
  }
});

test('late repository metadata reorders a long PoC list by stars regardless of CVE spelling', async t => {
  let finishMetadata;
  const repositories = new Promise(resolve => { finishMetadata = resolve; });
  const named = 'https://github.com/owner/CVE-2021-1675';
  const alias = 'https://github.com/nemo-wq/PrintNightmare-CVE-2021-34527';
  const unknown = 'https://github.com/owner/unknown';
  const entries = [{ cve: 'CVE-2021-1675', desc: 'PrintNightmare',
    poc: [named, unknown, ...Array.from({length: 25}, (_, i) => `https://github.com/owner/CVE-2021-1675-${i}`), alias] }];
  const { context, elements } = startPage(t, { search: '?q=CVE-2021-1675', entries, repositories,
                                              trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  vm.runInContext("state.pocOpen.add('CVE-2021-1675'); renderResults(null)", context);
  finishMetadata({ 'owner/cve-2021-1675': [0, '2026-10-21'], 'nemo-wq/printnightmare-cve-2021-34527': [177, '2021-06-29'] });
  await new Promise(setImmediate);
  const links = Array.from(vm.runInContext('rankedLinks(dataset[0])', context));
  assert.equal(links.length, 28);
  assert.deepEqual(links.slice(0, 2), [alias, named]);
  assert.ok(links.indexOf(unknown) > 1);
  const html = elements.get('[data-results]').innerHTML;
  assert.ok(html.indexOf(`href="${alias}"`) < html.indexOf(`href="${named}"`));
  assert.match(html, /177 <span class="star">★/);
  assert.equal(vm.runInContext("state.pocOpen.has('CVE-2021-1675')", context), true);
});

test('an open tab refreshes one complete data snapshot without losing its search or expansion', async t => {
  let finishOldMetadata;
  const repositories = new Promise(resolve => { finishOldMetadata = resolve; });
  const original = { generated: '2026-10-21T10:00:00Z', with_pocs: 1, total_cves: 1, items: [], landed: [] };
  const { context, elements } = startPage(t, { search: '?q=widget&src=github&sort=newest', repositories, trending: original });
  vm.runInContext("Date.now = () => Date.parse('2026-10-21T12:30:00Z')", context);
  await new Promise(setImmediate);
  vm.runInContext("state.pocOpen.add('CVE-2026-1234')", context);
  const feed = { ...original, generated: '2026-10-21T12:00:00Z', refreshed: '2026-10-21T11:00:00Z' };
  const entries = [{ cve: 'CVE-2026-1234', desc: 'widget', poc: ['https://github.com/owner/current'] }];
  const data = { '/trending_poc.json': feed, '/CVE_list.json': entries,
    '/repo_meta.json': { 'owner/current': [42, '2026-10-21'] }, '/cvss.json': {},
    '/advisories.json': {}, '/nuclei.json': {}, '/kev.json': {}, '/epss.json': {} };
  context.fetch = async url => ({ ok: true, json: async () => data[url.split('?')[0]] });
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), true);
  finishOldMetadata({ 'owner/current': [1, '2020-01-01'] });
  await new Promise(setImmediate);
  assert.equal(elements.get('[data-refreshed]').textContent, 'index refreshed 2 hours ago');
  assert.equal(elements.get('[data-refreshed]').title, 'Index refreshed 2026-10-21 11:00 UTC\nIndex built 2026-10-21 12:00 UTC');
  assert.equal(vm.runInContext('state.query', context), 'widget');
  assert.equal(vm.runInContext('state.sort', context), 'NEWEST');
  assert.equal(vm.runInContext("[...state.filters.source].join(',')", context), 'GITHUB');
  assert.equal(vm.runInContext("state.pocOpen.has('CVE-2026-1234')", context), true);
  assert.equal(vm.runInContext("repoMeta['owner/current'][0]", context), 42);
  assert.match(elements.get('[data-results]').innerHTML, /42 <span class="star">★/);
  assert.doesNotMatch(elements.get('[data-results]').innerHTML, /href="https:\/\/github.com\/owner\/poc"/);
  vm.runInContext("Date.now = () => Date.parse('2026-10-21T14:00:00Z')", context);
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), false);
  assert.equal(elements.get('[data-refreshed]').textContent, 'index refreshed 3 hours ago');
});

test('a fresh build does not hide a four-day gap in full refreshes', async t => {
  const feed = { generated: '2026-12-20T05:57:35.506754+00:00', refreshed: '2026-12-16T03:22:06+00:00',
    with_pocs: 1, total_cves: 1, items: [], landed: [] };
  const { context, elements } = startPage(t, { trending: feed });
  vm.runInContext("Date.now = () => Date.parse('2026-12-20T06:05:05Z')", context);
  await new Promise(setImmediate);
  const label = elements.get('[data-refreshed]');
  assert.equal(label.textContent, 'index refreshed 99 hours ago');
  assert.equal(label.title, 'Index refreshed 2026-12-16 03:22 UTC\nIndex built 2026-12-20 05:57 UTC');
});

test('the footer distinguishes a build from a complete refresh and keeps aging offline', async t => {
  const feed = { generated: '2026-10-21T12:00:00+02:00', with_pocs: 1, total_cves: 1, items: [], landed: [] };
  const { context, elements } = startPage(t, { trending: feed });
  vm.runInContext("Date.now = () => Date.parse('2026-10-21T10:05:00Z')", context);
  await new Promise(setImmediate);
  const label = elements.get('[data-refreshed]');
  assert.equal(label.textContent, 'index built 5 minutes ago');
  assert.equal(label.title, 'Index built 2026-10-21 10:00 UTC');
  vm.runInContext("Date.now = () => Date.parse('2026-10-21T10:06:00Z'); refreshTrendAges()", context);
  assert.equal(label.textContent, 'index built 6 minutes ago');
});

test('failed or mixed-generation refreshes keep the previous searchable data', async t => {
  const original = { generated: '2026-10-21T10:00:00Z', refreshed: '2026-10-21T08:00:00Z',
    with_pocs: 1, total_cves: 1, items: [], landed: [] };
  const { context, elements } = startPage(t, { search: '?q=widget', trending: original });
  vm.runInContext("Date.now = () => Date.parse('2026-10-21T10:05:00Z')", context);
  await new Promise(setImmediate);
  for (const failure of ['download', 'changed', 'incomplete']) {
    const now = failure === 'download' ? '2026-10-21T16:00:00Z' : '2026-10-21T18:00:00Z';
    vm.runInContext(`Date.now = () => Date.parse('${now}')`, context);
    let feeds = 0;
    context.fetch = async url => {
      const file = url.split('?')[0];
      if (failure === 'download' && file === '/repo_meta.json') throw new Error('Unavailable');
      const payload = file === '/trending_poc.json'
        ? { ...original, refreshed: '2026-10-21T10:50:00Z',
            generated: ++feeds > 1 && failure === 'changed' ? '2026-10-21T12:00:00Z' : '2026-10-21T11:00:00Z' }
        : file === '/CVE_list.json' ? [{ cve: 'CVE-2026-1234', desc: 'changed',
          poc: failure === 'incomplete' ? [] : ['https://example.org/report'] }] : {};
      return { ok: true, json: async () => payload };
    };
    assert.equal(await within(vm.runInContext('refreshData(true)', context)), false);
    if (failure === 'changed') assert.equal(feeds, 2);
    assert.equal(vm.runInContext('dataset[0].desc', context), 'widget');
    assert.equal(vm.runInContext('indexMeta.generated', context), original.generated);
    assert.equal(vm.runInContext('indexMeta.refreshed', context), original.refreshed);
    const hours = failure === 'download' ? 6 : 8;
    assert.equal(elements.get('[data-refreshed]').textContent,
      `index refreshed ${hours + 2} hours ago`);
  }
});

test('invalid KEV responses do not turn a bookmarked filter into a false zero', async t => {
  const feed = { generated: '2026-10-21T10:00:00Z', with_pocs: 1, total_cves: 1, items: [], landed: [] };
  for (const lateFeed of [false, true]) for (const kev of [null, [], 'invalid']) {
    let finishFeed;
    const trending = lateFeed ? new Promise(resolve => { finishFeed = resolve; }) : feed;
    const { elements } = startPage(t, { search: '?q=widget&kev=1', kev, trending });
    await new Promise(setImmediate);
    if (lateFeed) {
      assert.equal(notice(elements), 'Not loaded: exploited status');
      finishFeed(feed);
      await new Promise(setImmediate);
    }
    assert.equal(elements.get('[data-stat-pocs]').textContent, '1');
    assert.equal(elements.get('[data-stat-kev]').textContent, '');
    assert.equal(elements.get('[data-filter-kev]').disabled, true);
    assert.equal(notice(elements), 'Not loaded: exploited status');
    assert.match(elements.get('[data-results]').innerHTML, /href="\/CVE-2026-1234"/);
  }
});

test('a valid empty KEV update clears the previous count', async t => {
  const feed = { generated: '2026-10-21T10:00:00Z', with_pocs: 1, total_cves: 1, items: [], landed: [] };
  const entries = [{ cve: 'CVE-2026-1234', desc: 'widget', poc: ['https://example.org/report'] }];
  const { elements, context } = startPage(t, { entries, trending: feed, kev: { 'CVE-2026-1234': ['2026-10-21', 0] } });
  await new Promise(setImmediate);
  assert.equal(elements.get('[data-stat-kev]').textContent, '1');
  const next = { ...feed, generated: '2026-10-21T11:00:00Z' };
  context.fetch = async url => ({ ok: true, json: async () => url.startsWith('/trending_poc.json') ? next
    : url.startsWith('/CVE_list.json') ? entries : {} });
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), true);
  assert.equal(elements.get('[data-stat-kev]').textContent, '0');
});

test('a malformed index fails visibly and a mismatched first load retries the same publication', async t => {
  const feed = { generated: '2026-10-21T10:00:00Z', with_pocs: 1, total_cves: 1, items: [], landed: [] };
  for (const entries of [{}, []]) {
    const { elements, context } = startPage(t, { search: '?q=widget', entries, trending: feed });
    await new Promise(setImmediate);
    assert.equal(elements.get('[data-status]').textContent, 'Index unavailable');
    if (Array.isArray(entries)) assert.equal(elements.get('[data-years]').innerHTML, '');
    context.fetch = async url => ({ ok: true, json: async () => url.startsWith('/trending_poc.json') ? feed
      : url.startsWith('/CVE_list.json') ? [{ cve: 'CVE-2026-1234', desc: 'widget', poc: ['https://example.org/report'] }] : {} });
    assert.equal(await within(vm.runInContext('refreshData(true)', context)), true);
    assert.equal(elements.get('[data-notices]').hidden, true);
    assert.match(elements.get('[data-results]').innerHTML, /href="\/CVE-2026-1234"/);
  }
});

test('failed enrichment cannot silently apply bookmarked filters against empty data', async t => {
  const { context, elements } = startPage(t, {
    search: '?q=widget&kev=1&sev=critical', cvssError: true,
    kev: Promise.reject(new Error('KEV unavailable')), trending: new Promise(() => {})
  });
  await new Promise(setImmediate);
  assert.equal(vm.runInContext('state.kevOnly', context), true);
  assert.equal(vm.runInContext('state.filters.severity.size', context), 1);
  assert.match(elements.get('[data-results]').innerHTML, /href="\/CVE-2026-1234"/);
  assert.equal(notice(elements), 'Not loaded: exploited status, CVSS');
});

test('only a search says which of its facts did not load', async t => {
  for (const [search, said] of [['', ''], ['?q=widget', 'Not loaded: exploited status, CVSS, Nuclei severities, EPSS, stars, references']]) {
    const { elements } = startPage(t, { search, fetchImpl: async url => url.startsWith('/CVE_list.json')
      ? { ok: true, json: async () => [{ cve: 'CVE-2026-1234', desc: 'widget', poc: ['https://example.org/report'] }] }
      : { ok: false, status: 503 } });
    await new Promise(setImmediate);
    assert.equal(elements.get('[data-notices]').textContent, said);
    assert.equal(elements.get('[data-notices]').hidden, !said);
    if (said) assert.match(elements.get('[data-results]').innerHTML, /href="\/CVE-2026-1234"/);
  }
});

test('a bookmarked filter waits for its data instead of listing what it would drop', async t => {
  const entries = ['CVE-2026-1234', 'CVE-2026-1235'].map(cve => ({ cve, desc: 'widget', poc: ['https://example.org/' + cve] }));
  for (const [search, file, late] of [['?q=widget&kev=1', '/kev.json', { 'CVE-2026-1234': ['2026-10-21', 0] }],
    ['?q=widget&sev=critical', '/cvss.json', { 'CVE-2026-1234': [['3.1', 9.8, 'CRITICAL']], 'CVE-2026-1235': [['3.1', 3.1, 'LOW']] }]]) {
    for (const outcome of ['arrives', 'fails']) {
      let settle;
      const { context, elements } = startPage(t, { search, entries, fetchImpl: url => new Promise((resolve, reject) => {
        const answer = data => resolve({ ok: true, json: async () => data });
        if (url === file) settle = () => outcome === 'fails' ? reject(new Error('timed out')) : answer(late);
        else if (url !== '/trending_poc.json') answer(url === '/CVE_list.json' ? entries : {});
      }) });
      await until(context, 'state.ready');
      assert.equal(elements.get('[data-status]').textContent, 'Loading', search);
      assert.equal(elements.get('[data-results]').innerHTML, '');
      assert.equal(elements.get('[data-notices]').hidden, true);
      settle();
      await new Promise(setImmediate);
      const html = elements.get('[data-results]').innerHTML;
      assert.match(html, /href="\/CVE-2026-1234"/);
      assert.equal(html.includes('href="/CVE-2026-1235"'), outcome === 'fails');
      assert.equal(elements.get('[data-notices]').hidden, outcome === 'arrives');
    }
  }
});

test('a filter switched on before all its data has come takes the list away until it can be applied', async t => {
  const entries = ['CVE-2026-1234', 'CVE-2026-1235'].map(cve => ({ cve, desc: 'widget', poc: ['https://example.org/' + cve] }));
  for (const search of ['?q=widget', '']) {
    let finish;
    const { context, elements } = startPage(t, { search, entries, fetchImpl: url => new Promise(resolve => {
      const answer = data => resolve({ ok: true, json: async () => data });
      if (url === '/nuclei.json') finish = () => answer({});
      else if (url !== '/trending_poc.json') answer(url === '/CVE_list.json' ? entries : url === '/cvss.json'
        ? { 'CVE-2026-1234': [['3.1', 9.8, 'CRITICAL']], 'CVE-2026-1235': [['3.1', 3.1, 'LOW']] } : {});
    }) });
    const chips = elements.get('[data-filter-chips="severity"]');
    const critical = { disabled: true, dataset: { filterValue: 'CRITICAL' }, setAttribute() {},
      closest: selector => selector === '[data-filter-value]' ? critical : null };
    chips.querySelectorAll = selector => [critical].filter(chip => chip.closest(selector));
    await until(context, 'state.ready && cvssLoaded');
    assert.equal(elements.get('[data-trending]').hidden, Boolean(search));
    chips.events.click({ target: critical });
    assert.equal(elements.get('[data-status]').textContent, 'Loading');
    assert.equal(elements.get('[data-results]').innerHTML, '');
    assert.equal(elements.get('[data-trending]').hidden, true);
    finish();
    await new Promise(setImmediate);
    assert.match(elements.get('[data-results]').innerHTML, /href="\/CVE-2026-1234"/);
    assert.doesNotMatch(elements.get('[data-results]').innerHTML, /href="\/CVE-2026-1235"/);
  }
});

test('requested filters recover after an outage without losing the bookmark or ignoring a clear', async t => {
  for (const cleared of [false, true]) {
    const entries = ['CVE-2026-1234', 'CVE-2026-1235'].map(cve => ({ cve, desc: 'widget', poc: ['https://github.com/owner/' + cve] }));
    const feed = { generated: '2026-10-21T10:00:00Z', with_pocs: 2, total_cves: 2, items: [], landed: [] };
    const { context, elements } = startPage(t, { search: '?q=widget&kev=1&sev=critical', entries, cvssError: true,
      kev: Promise.reject(new Error('Unavailable')), trending: feed });
    await new Promise(setImmediate);
    assert.match(elements.get('[data-results]').innerHTML, /href="\/CVE-2026-1235"/);
    if (cleared) vm.runInContext('state.kevOnly = false; state.filters.severity = new Set(FILTER_OPTIONS.severity.map(([value]) => value))', context);
    context.fetch = async url => ({ ok: true, json: async () => {
      const file = url.split('?')[0];
      return file === '/trending_poc.json' ? feed : file === '/CVE_list.json' ? entries
        : file === '/kev.json' ? { 'CVE-2026-1234': ['2026-10-21', false],
                                   'CVE-2026-1235': ['2026-10-21', false] }
        : file === '/cvss.json' ? { 'CVE-2026-1234': [['3.1', 9.8, 'CRITICAL', '', 'nvd', 'Primary']],
                                    'CVE-2026-1235': [['3.1', 3.1, 'LOW', '', 'nvd', 'Primary']] } : {};
    }});
    assert.equal(await within(vm.runInContext('refreshData(true)', context)), false);
    assert.equal(vm.runInContext('state.kevOnly', context), !cleared);
    assert.equal(vm.runInContext('state.filters.severity.size', context), cleared ? 4 : 1);
    assert.match(elements.get('[data-results]').innerHTML, /href="\/CVE-2026-1234"/);
    assert.equal(elements.get('[data-results]').innerHTML.includes('href="/CVE-2026-1235"'), cleared);
    assert.equal(elements.get('[data-notices]').hidden, true);
  }
});

test('equal-star links use the same code-point ordering as static CVE pages', async t => {
  const urls = ['poc_1', 'poc1', 'poc-1'].map(name => 'https://github.com/owner/' + name);
  const entries = [{ cve: 'CVE-2026-1234', desc: 'widget', poc: urls }];
  const repositories = Object.fromEntries(urls.map(url => [url.slice('https://github.com/'.length), [10, '2026-10-21']]));
  const { context } = startPage(t, { entries, repositories, trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  assert.deepEqual(Array.from(vm.runInContext('rankedLinks(dataset[0])', context)), [...urls].sort());
});

test('missing repository metadata is noted and retried even without a newer publication', async t => {
  const feed = { generated: '2026-10-21T10:00:00Z', with_pocs: 1, total_cves: 1, items: [], landed: [] };
  const entries = [{ cve: 'CVE-2026-1234', desc: 'widget', poc: ['https://github.com/owner/poc', 'https://github.com/owner/unstarred'] }];
  const { context, elements } = startPage(t, { search: '?q=widget', entries, trending: feed,
    repositories: Promise.reject(new Error('Metadata temporarily unavailable')) });
  await new Promise(setImmediate);
  assert.equal(notice(elements), 'Not loaded: stars');
  assert.doesNotMatch(elements.get('[data-results]').innerHTML, /poc-stars|poc-age/);
  context.fetch = async url => ({ ok: true, json: async () => {
    const file = url.split('?')[0];
    return file === '/trending_poc.json' ? feed : file === '/CVE_list.json' ? entries
      : file === '/repo_meta.json' ? { 'owner/poc': [3, '2026-10-21'], 'owner/unstarred': [0, '2026-10-21'] } : {};
  }});
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), false);
  assert.match(elements.get('[data-results]').innerHTML, /3 <span class="star">★/);
  // A measured zero prints no stars, and its last push says it was measured.
  assert.match(elements.get('[data-results]').innerHTML,
    /title="Repository stars: owner\/unstarred"><\/span><span class="poc-age" title="Repository last push: 2026-10-21 UTC">/);
  assert.equal(elements.get('[data-notices]').hidden, true);
});

test('curated artifact paths survive search rendering', async t => {
  const { context } = startPage(t, { trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  const base = 'https://github.com/google/security-research';
  const variants = ['lts', 'mitigation'].map(kind => `${base}/tree/master/pocs/linux/kernelctf/CVE-2024-26642_${kind}`);
  const template = 'https://github.com/projectdiscovery/nuclei-templates/blob/main/http/Test.yaml?version=One#Request';
  const entry = { cve: 'CVE-2024-26642', poc: ['https://github.com/example/poc'],
    collections: [...variants, variants[0].replace('google/security-research', 'GOOGLE/Security-Research')],
    nuclei: [template, template.replace('Test.yaml', 'test.yaml')] };
  context.variantEntry = entry;
  vm.runInContext(`metadata = { 'CVE-2024-26642': { advisories: [[${JSON.stringify(base)}, ['Exploit']]] } };`, context);
  for (const fn of ['entryLinks', 'rankedLinks']) {
    const links = Array.from(vm.runInContext(`${fn}(variantEntry)`, context));
    assert.equal(links.length, 5);
    for (const url of [...variants, template, template.replace('Test.yaml', 'test.yaml')]) assert.ok(links.includes(url), url);
  }
  assert.match(vm.runInContext('resultRow(variantEntry)', context), /aria-expanded="false">1 reference<\/button>/);
  assert.ok(!vm.runInContext('resultRow(variantEntry)', context).includes(`href="${base}"`));
  const html = vm.runInContext("state.advisoryOpen.add('CVE-2024-26642'); resultRow(variantEntry)", context);
  for (const url of variants) assert.ok(html.includes(`href="${url}"`));
  assert.match(html, /aria-expanded="true">1 reference<\/button>/);
  assert.ok(html.slice(html.indexOf('<div class="result-refs">')).includes(`<a href="${base}"`));
});

test('search keeps distinct reviewed source files from one repository', async t => {
  const { context } = startPage(t, { trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  const repo = 'https://github.com/ananyadwivedi1010/INE_Assignment';
  const base = `${repo}/blob/a6f10a8397f0460c8b8cadab7676b0b433fae9d9/scripts/`;
  const pins = ['detect_cve.py', 'validate_cgi_handling.py', 'validate_traversal.py'].map(path => base + path);
  context.reviewedEntry = { cve: 'CVE-2021-41773', poc: pins };
  const links = Array.from(vm.runInContext('rankedLinks(reviewedEntry)', context));
  assert.deepEqual(links, pins.slice().sort());
  const html = vm.runInContext('resultRow(reviewedEntry)', context);
  for (const pin of pins) assert.ok(html.includes(`href="${pin}"`), pin);
  for (const path of ['detect_cve.py', 'validate_cgi_handling.py', 'validate_traversal.py']) {
    assert.ok(html.includes(`>ananyadwivedi1010/INE_Assignment/scripts/${path}</a>`), path);
  }
});

test('a curated branch does not hide a reviewed immutable source', async t => {
  const { context } = startPage(t, { trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  const repo = 'https://github.com/tenable/poc';
  const path = 'SchneiderElectric/InduSoft/cve_2018_8840_indusoft_rce.py';
  const pin = `${repo}/blob/2e059363445565bee52566cf34ebc7f5982e5610/${path}`;
  const collection = `${repo}/blob/master/${path}`;
  context.reviewedEntry = { cve: 'CVE-2018-8840', poc: [pin], collections: [collection] };
  const links = Array.from(vm.runInContext('entryLinks(reviewedEntry)', context));
  assert.deepEqual(links, [collection, pin]);
  const html = vm.runInContext('resultRow(reviewedEntry)', context);
  assert.ok(html.includes(`href="${pin}"`));
  assert.ok(html.includes(`href="${collection}"`));
});

test('advisories from a PoC repository are hidden only when they repeat a listed PoC URL', async t => {
  const { context } = startPage(t, { trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  const repo = 'https://github.com/owner/poc';
  const template = 'https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2026/CVE-2026-1234.yaml';
  const distinct = [`${repo}/commit/0123abc`, `${repo}/issues/7`, `${repo}/releases/tag/v1.2.3`, `${repo}/blob/main/exploit.py`,
    template.replace('CVE-2026-1234', 'cve-2026-1234'), `${template}?plain=1`, `${template}#L10`];
  const duplicates = [repo, 'https://github.com/OWNER/PoC', template,
    template.replace('projectdiscovery/nuclei-templates', 'ProjectDiscovery/Nuclei-Templates')];
  context.advisoryEntry = { cve: 'CVE-2026-1234', poc: [repo], nuclei: [template] };
  context.advisoryRows = [...duplicates, ...distinct].map(url => [url, ['Patch']]);
  vm.runInContext("metadata = { 'CVE-2026-1234': { advisories: advisoryRows } }; state.advisoryOpen.add('CVE-2026-1234')", context);
  const html = vm.runInContext('resultRow(advisoryEntry)', context);
  assert.deepEqual(exploits(html), [repo, template]);
  assert.match(html, />7 references<\/button>/);
  const advisories = html.slice(html.indexOf('<div class="result-refs">'), html.lastIndexOf('</div>\n  <div>'));
  assert.deepEqual([...advisories.matchAll(/<a href="([^"]+)"/g)].map(match => match[1]), distinct);
});

test('CVE references name vendor, patch and advisory links and leave the rest nofollow and unnamed', async t => {
  const { context } = startPage(t, { trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  const rows = [
    ['https://vendor.example/advisory', ['Vendor Advisory', 'Patch', 'Exploit'], 'Vendor', 'noopener'],
    ['https://github.com/vendor/project/commit/0123abc', ['Patch', 'Exploit'], 'Patch', 'noopener'],
    ['https://lists.example/thread', ['Third Party Advisory', 'Exploit'], 'Advisory', 'noopener'],
    ['https://research.example/report', ['Third Party Advisory', 'CVE Record'], 'Advisory', 'noopener'],
    ['https://github.com/advisories/GHSA-2345-6789-abcd', ['GitHub Advisory'], 'Advisory', 'noopener'],
    ['https://vendor.example/workaround', ['Mitigation'], 'Advisory', 'noopener'],
    ['https://cert.example/notes/1234', ['Advisory'], 'Advisory', 'noopener'],
    ['https://github.com/vendor/project', ['Product', 'CVE Record'], '', 'nofollow noopener'],
    ['https://github.com/vendor/project/issues/7', ['Issue Tracking'], '', 'nofollow noopener'],
    ['https://github.com/vendor/project/releases/tag/v1.2.3', ['Release Notes'], '', 'nofollow noopener'],
    ['https://blog.example/analysis', ['Reference'], '', 'nofollow noopener'],
    ['https://cna.example/record', ['CVE Record'], '', 'nofollow noopener'],
    ['https://research.example/reproduction', ['Exploit', 'CVE Record'], '', 'nofollow noopener'],
    ['https://github.com/user-attachments/files/24473682/environment_newline_injection.sh', ['Exploit'], '', 'nofollow noopener'],
    ['https://www.rfc-editor.org/rfc/rfc9110', ['Exploit'], '', 'nofollow noopener'],
    ['https://archive.example/untagged', [], '', 'nofollow noopener']
  ];
  context.referenceEntry = { cve: 'CVE-2026-1234', poc: ['https://github.com/owner/poc'] };
  context.referenceRows = rows.map(([url, tags]) => [url, tags]);
  vm.runInContext("metadata = { 'CVE-2026-1234': { advisories: referenceRows } }; state.advisoryOpen.add('CVE-2026-1234')", context);
  const html = vm.runInContext('resultRow(referenceEntry)', context);
  assert.match(html, />16 references<\/button>/);
  const references = html.slice(html.indexOf('<div class="result-refs">'), html.lastIndexOf('</div>\n  <div>'));
  const pattern = /<a href="([^"]+)" target="_blank" rel="([^"]+)">[^<]+<\/a><\/span>(?:<span class="poc-tag" title="([^"]*)">([A-Z][a-z]+)<\/span>)?<\/div>/g;
  assert.deepEqual([...references.matchAll(pattern)].map(([, url, rel, title = '', tag = '']) => [url, title, tag, rel]),
    rows.map(([url, tags, tag, rel]) => [url, tag && tags.join(', '), tag, rel]));
});

test('PoC rows link a confirmed Wayback snapshot and otherwise offer a labelled lookup', async t => {
  const archived = 'https://github.com/owner/archived-poc';
  const other = 'https://www.exploit-db.com/exploits/50592';
  const snapshot = `https://web.archive.org/web/20251021093000/${archived}`;
  const entries = [{ cve: 'CVE-2026-1234', desc: 'widget', poc: [archived], edb: [other] }];
  const { elements } = startPage(t, { search: '?q=widget', entries, trending: new Promise(() => {}),
    archives: { [archived]: { url: snapshot, timestamp: '20251021093000' } } });
  await new Promise(setImmediate);
  const html = elements.get('[data-results]').innerHTML;
  assert.ok(html.includes(`<a class="wayback is-snapshot" href="${snapshot}" target="_blank" rel="nofollow noopener" ` +
    'title="Wayback Machine page snapshot, captured 2025-10-21 09:30 UTC" ' +
    'aria-label="snapshot of owner/archived-poc on the Wayback Machine, captured 2025-10-21 09:30 UTC">snapshot</a>'));
  assert.ok(html.includes(`<a class="wayback is-lookup" href="https://web.archive.org/web/*/${other}" target="_blank" rel="nofollow noopener" ` +
    'title="Search the Wayback Machine for captures; none confirmed" ' +
    'aria-label="find archive of EDB-50592 on the Wayback Machine">find archive</a>'));
  assert.equal(html.match(/class="wayback /g).length, 2);
  // The original stays the PoC link and the count is unchanged.
  assert.ok(html.includes(`<a href="${archived}" target="_blank" rel="nofollow noopener">owner/archived-poc</a>`));
  assert.deepEqual(exploits(html), [archived, other]);
  assert.doesNotMatch(html, /web\.archive\.org\/save/);
});

test('malformed or untrusted snapshot records fall back to a lookup and links are escaped', async t => {
  const { context } = startPage(t, { trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  const url = 'https://github.com/owner/poc';
  const stamp = '20251021093000';
  const snapshot = `https://web.archive.org/web/${stamp}/${url}`;
  const untrusted = [
    { url: `http://web.archive.org/web/${stamp}/${url}`, timestamp: stamp },
    { url: `https://web.archive.org.example/web/${stamp}/${url}`, timestamp: stamp },
    { url: `https://example.com/web.archive.org/web/${stamp}/${url}`, timestamp: stamp },
    { url: `https://user@web.archive.org/web/${stamp}/${url}`, timestamp: stamp },
    { url: `https://web.archive.org/save/${url}`, timestamp: stamp },
    { url: `https://web.archive.org/web/*/${url}`, timestamp: stamp },
    { url: `https://web.archive.org/web/${stamp}id_/${url}`, timestamp: stamp },
    { url: `https://web.archive.org/web/2025102109300/${url}`, timestamp: '2025102109300' },
    { url: `https://web.archive.org/web/20250230093000/${url}`, timestamp: '20250230093000' },
    { url: `https://web.archive.org/web/20251021240000/${url}`, timestamp: '20251021240000' },
    { url: `https://web.archive.org/web/19951021093000/${url}`, timestamp: '19951021093000' },
    { url: snapshot, timestamp: '20251021093001' },
    { url: snapshot, timestamp: Number(stamp) },
    { url: snapshot },
    { url: `https://web.archive.org/web/${stamp}/javascript:alert(1)`, timestamp: stamp },
    { url: `https://web.archive.org/web/${stamp}/https://example.com/poc`, timestamp: stamp },
    { url: `https://web.archive.org/web/${stamp}/https://github.com/owner/other`, timestamp: stamp },
    { url: `${snapshot}"><script>alert(1)</script>`, timestamp: stamp },
    { url: `${snapshot} onmouseover=alert(1)`, timestamp: stamp },
    snapshot, null, [snapshot, stamp]
  ];
  for (const record of untrusted) {
    context.record = record;
    const row = vm.runInContext(`archives = { ${JSON.stringify(url)}: record }; pocRow(${JSON.stringify(url)})`, context);
    assert.ok(row.includes(`<a class="wayback is-lookup" href="https://web.archive.org/web/*/${url}"`), JSON.stringify(record));
    assert.doesNotMatch(row, /is-snapshot|<script|onmouseover/);
  }
  // Scheme and www. do not change the page; an explicit port does.
  context.record = { url: `https://web.archive.org/web/${stamp}/http://www.github.com/owner/poc`, timestamp: stamp };
  assert.match(vm.runInContext(`archives = { ${JSON.stringify(url)}: record }; pocRow(${JSON.stringify(url)})`, context),
    /class="wayback is-snapshot"/);
  context.record = { url: `https://web.archive.org/web/${stamp}/http://www.github.com:80/owner/poc`, timestamp: stamp };
  assert.match(vm.runInContext(`archives = { ${JSON.stringify(url)}: record }; pocRow(${JSON.stringify(url)})`, context),
    /class="wayback is-lookup"/);
  const ported = 'http://github.com:80/owner/poc';
  context.record = { url: `https://web.archive.org/web/${stamp}/http://github.com:80/owner/poc/`, timestamp: stamp };
  assert.match(vm.runInContext(`archives = { ${JSON.stringify(ported)}: record }; archiveLink(${JSON.stringify(ported)}, 'poc')`, context),
    /class="wayback is-snapshot"/);
  context.record = { url: `https://web.archive.org/web/${stamp}/https://github.com/OWNER/POC/`, timestamp: stamp };
  assert.match(vm.runInContext(`archives = { ${JSON.stringify(url)}: record }; pocRow(${JSON.stringify(url)})`, context),
    /class="wayback is-snapshot"/);
  for (const [original, changed] of [
    ['https://example.com/blog/post', 'https://example.com/blog/post/'],
    ['https://github.com/owner/poc/blob/main/README.md', 'https://github.com/owner/poc/blob/main/README.md/'],
    [rawFile('poc.py'), rawFile('poc.py/')]
  ]) {
    context.record = { url: `https://web.archive.org/web/${stamp}/${changed}`, timestamp: stamp };
    assert.match(vm.runInContext(`archives = { ${JSON.stringify(original)}: record }; ` +
      `archiveLink(${JSON.stringify(original)}, 'poc')`, context), /class="wayback is-lookup"/);
  }
  const raw = rawFile('poc.py');
  context.record = { url: `https://web.archive.org/web/${stamp}/${raw.replace('/owner/poc/', '/OWNER/POC/')}`,
    timestamp: stamp };
  assert.match(vm.runInContext(`archives = { ${JSON.stringify(raw)}: record }; archiveLink(${JSON.stringify(raw)}, 'poc')`, context),
    /class="wayback is-snapshot"/);
  const anchored = `${url}#proof`;
  context.record = { url: snapshot, timestamp: stamp };
  assert.match(vm.runInContext(`archives = { ${JSON.stringify(anchored)}: record }; ` +
    `archiveLink(${JSON.stringify(anchored)}, 'poc')`, context), /class="wayback is-snapshot"/);
  const query = "https://example.com/exploit?id=1&name='x'";
  context.record = { url: `https://web.archive.org/web/${stamp}/${query}`, timestamp: stamp };
  const linked = vm.runInContext(`archives = { ${JSON.stringify(query)}: record }; archiveLink(${JSON.stringify(query)}, '<b>"label"</b>')`, context);
  assert.ok(linked.includes(`href="https://web.archive.org/web/${stamp}/https://example.com/exploit?id=1&amp;name=&#39;x&#39;"`));
  assert.ok(linked.includes('aria-label="snapshot of &lt;b&gt;&quot;label&quot;&lt;/b&gt; on the Wayback Machine, captured 2025-10-21 09:30 UTC"'));
  const lookup = vm.runInContext(`archives = {}; archiveLink(${JSON.stringify(query)}, 'label')`, context);
  assert.ok(lookup.includes('href="https://web.archive.org/web/*/https://example.com/exploit?id=1&amp;name=&#39;x&#39;"'));
});

test('an archived fallback stands in for its original without a second archive link', async t => {
  const original = 'https://github.com/owner/php2shell-poc';
  const fallback = `https://web.archive.org/web/20240101120000/${original}`;
  const live = 'https://github.com/owner/live';
  const entries = [
    { cve: 'CVE-2026-1000', desc: 'Pending details', poc: [live, fallback] },
    { cve: 'CVE-2026-2000', desc: 'A report mentions php2shell in passing.', poc: ['https://github.com/owner/unrelated'] }
  ];
  const { context, elements } = startPage(t, { search: '?q=php2shell', entries, trending: new Promise(() => {}),
    repositories: { 'owner/php2shell-poc': [50, '2024-01-01'], 'owner/live': [10, '2026-10-01'] },
    archives: { [original]: { url: fallback, timestamp: '20240101120000' } } });
  while (!vm.runInContext('wordIndex.ready', context)) await new Promise(setImmediate);
  await new Promise(setImmediate);
  const search = (query, scan = false) => {
    context.query = query;
    return Array.from(vm.runInContext(`runSearch(query, ${scan})`, context), row => row.cve);
  };
  // Matched, filtered and ranked as the original would be, not as web.archive.org.
  assert.deepEqual(search('php2shell'), ['CVE-2026-1000', 'CVE-2026-2000']);
  assert.deepEqual(search('php2shell'), search('php2shell', true));
  assert.deepEqual(search('archive'), []);
  assert.deepEqual([...vm.runInContext('entrySources(dataset[0])', context)], ['GITHUB']);
  assert.deepEqual(Array.from(vm.runInContext('rankedLinks(dataset[0])', context)), [fallback, live]);
  const html = elements.get('[data-results]').innerHTML;
  assert.deepEqual(exploits(html), [fallback, live, 'https://github.com/owner/unrelated']);
  assert.ok(html.includes(`<a href="${fallback}" ` +
    'aria-label="owner/php2shell-poc, archived page snapshot captured 2024-01-01 12:00 UTC" target="_blank" ' +
    'rel="nofollow noopener">owner/<mark>php2shell</mark>-poc</a>'));
  assert.ok(html.includes('<span class="wayback is-archived" title="Wayback Machine page snapshot captured 2024-01-01 12:00 UTC, ' +
    'linked in place of the original" aria-hidden="true">archived</span>'));
  // The lost original is never linked, and the snapshot gets no archive link of its own.
  assert.ok(!html.includes(`href="${original}"`));
  assert.ok(!html.includes(`/web/*/${fallback}`));
  assert.equal(html.match(/class="wayback is-lookup"/g).length, 2);
  const template = 'https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2021/CVE-2021-44228.yaml';
  assert.match(vm.runInContext(`pocRow('https://web.archive.org/web/20240101120000/${template}', true)`, context),
    /<a href="https:\/\/web\.archive\.org\/web\/20240101120000\/https:[^"]+" aria-label="CVE-2021-44228\.yaml, archived page snapshot captured 2024-01-01 12:00 UTC"[^>]*>CVE-2021-44228\.yaml<\/a><span class="poc-tag"[^>]*>Nuclei<\/span>/);
  // Other archive links, readable or not, get no Wayback control at all.
  for (const url of ['https://web.archive.org/web/2011/https://example.com/old', 'https://archive.org/details/exploit-kit']) {
    assert.doesNotMatch(vm.runInContext(`pocRow(${JSON.stringify(url)})`, context), /class="wayback/);
  }
});

test('saved files are disclosed beside a snapshot or a lookup without counting as PoCs', async t => {
  const repo = 'https://github.com/owner/poc';
  const pending = 'https://github.com/Owner/Other-PoC';
  const report = 'https://hackerone.com/reports/123456';
  const live = 'https://github.com/owner/live';
  const page = `https://web.archive.org/web/20261022160913/${repo}`;
  const newest = savedFile(rawFile('poc.py'));
  const spaced = savedFile(rawFile('src/exploit%20one.py'));
  const json = savedFile(`${report}.json`);
  const entries = [{ cve: 'CVE-2026-1234', desc: 'widget', poc: [repo, pending, report, live] }];
  const archives = {
    // One capture per file, the latest, however often the record lists it.
    [repo]: { url: page, timestamp: '20261022160913',
      files: [spaced, savedFile(rawFile('poc.py'), '20261021120000'), newest, newest] },
    // A page whose own snapshot is still pending.
    [pending]: { files: [savedFile(rawFile('run.sh', 'owner/other-poc'))] },
    [report]: { files: [json] },
    // Each file is also listed under its own original, which is no row.
    [newest.original]: { url: newest.url, timestamp: newest.timestamp }
  };
  const { elements } = startPage(t, { search: '?q=widget', entries, archives, trending: new Promise(() => {}),
    repositories: { 'owner/live': [90, '2026-10-01'], 'owner/poc': [50, '2026-10-01'], 'owner/other-poc': [10, '2026-10-01'] } });
  await new Promise(setImmediate);
  const html = elements.get('[data-results]').innerHTML;
  // Rows keep their star order and count, and each keeps one Wayback control.
  const order = [live, repo, pending, report].map(url => html.indexOf(`href="${url}"`));
  assert.ok(order[0] >= 0);
  assert.deepEqual([...order].sort((a, b) => a - b), order);
  assert.equal(exploits(html).length, 4);
  assert.equal(html.match(/class="wayback /g).length, 4);
  assert.equal(html.match(/<details /g).length, 3);
  assert.ok(html.includes(`<div class="poc-archive"><a class="wayback is-snapshot" href="${page}"`));
  assert.ok(html.includes('snapshot</a><details class="sources" style="--files:2" data-sources="https://github.com/owner/poc">' +
    '<summary title="Wayback Machine captures of individual files at pinned commits, not a copy of the whole repository" ' +
    'aria-label="2 files saved from owner/poc">2 files</summary><div class="sources-list">' +
    `<a href="${newest.url}" target="_blank" rel="nofollow noopener" ` +
    'title="Wayback Machine capture of poc.py at commit 0123456, 2026-10-22 16:10 UTC" ' +
    'aria-label="poc.py at commit 0123456 of owner/poc, Wayback Machine capture 2026-10-22 16:10 UTC">poc.py</a>' +
    `<a href="${spaced.url}" target="_blank" rel="nofollow noopener" ` +
    'title="Wayback Machine capture of src/exploit one.py at commit 0123456, 2026-10-22 16:10 UTC" ' +
    'aria-label="src/exploit one.py at commit 0123456 of owner/poc, Wayback Machine capture 2026-10-22 16:10 UTC">' +
    'src/exploit one.py</a></div></details></div>'));
  assert.ok(!html.includes('20261021120000'));
  assert.ok(html.includes(`find archive</a><details class="sources" style="--files:1" data-sources="${pending}">` +
    '<summary title="Wayback Machine captures of individual files at pinned commits, not a copy of the whole repository" ' +
    'aria-label="1 file saved from Owner/Other-PoC">1 file</summary>'));
  assert.ok(html.includes(`find archive</a><details class="sources" style="--files:1" data-sources="${report}">` +
    '<summary title="Wayback Machine capture of the report JSON" aria-label="1 file saved from hackerone.com/reports/123456">' +
    `1 file</summary><div class="sources-list"><a href="${json.url}" target="_blank" rel="nofollow noopener" ` +
    'title="Wayback Machine capture of 123456.json, the report JSON, 2026-10-22 16:10 UTC" ' +
    'aria-label="123456.json, the report JSON of hackerone.com/reports/123456, Wayback Machine capture 2026-10-22 16:10 UTC">' +
    '123456.json</a></div></details>'));
  // No saved file or snapshot is looked up again.
  assert.doesNotMatch(html, /\/web\/\*\/https:\/\/(?:web\.archive\.org|raw\.githubusercontent\.com|hackerone\.com\/reports\/123456\.json)/);
});

test('a shared archive shows only files and snapshots released for the displayed CVE', async t => {
  const { context } = startPage(t, { trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  const repo = 'https://github.com/owner/poc';
  const capture = savedFile(rawFile('CVE-2026-5678/poc.py'));
  context.record = { url: `https://web.archive.org/web/20261022161013/${repo}`,
    timestamp: '20261022161013', cves: ['CVE-2026-5678'],
    files: [{ ...capture, cves: ['CVE-2026-5678'] }] };
  const wrong = vm.runInContext(`archives = { ${JSON.stringify(repo)}: record }; ` +
    `archiveLink(${JSON.stringify(repo)}, 'poc', 'CVE-2026-1234') + ` +
    `sourceFiles(${JSON.stringify(repo)}, 'poc', new Set(), 'CVE-2026-1234')`, context);
  assert.match(wrong, /find archive/);
  assert.doesNotMatch(wrong, /class="sources"/);
  const correct = vm.runInContext(`archiveLink(${JSON.stringify(repo)}, 'poc', 'CVE-2026-5678') + ` +
    `sourceFiles(${JSON.stringify(repo)}, 'poc', new Set(), 'CVE-2026-5678')`, context);
  assert.match(correct, /class="wayback is-snapshot"/);
  assert.match(correct, /class="sources"/);
});

test('an exploit is listed once in a result however its address is written', async t => {
  const { context } = startPage(t, { trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  const listed = 'https://www.exploit-db.com/exploits/20605';
  const module = 'https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/widget.rb';
  const raw = module.replace('github.com', 'raw.githubusercontent.com').replace('/blob', '');
  context.entry = { cve: 'CVE-2026-1234', desc: 'Flaw.', msf: [module], edb: [listed], poc: [raw, raw.replace('master', '6.4'), 'http://www.exploit-db.com/exploits/20605/',
    'https://github.com/owner/poc', 'http://example.org/poc.html', 'https://www.example.org/poc.html'] };
  context.references = [['http://exploit-db.com/exploits/20605', []], ['https://example.org/advisory', []],
    ['https://github.com/Owner/PoC#readme', []]];
  const html = vm.runInContext("metadata = { 'CVE-2026-1234': { advisories: references } }; resultRow(entry)", context);
  assert.deepEqual(exploits(html).sort(), ['http://example.org/poc.html', 'https://github.com/owner/poc', module, raw.replace('master', '6.4'), listed]);
  assert.match(html, />1 reference<\/button>/);
  context.twin = { cve: 'CVE-2026-1235', edb: [listed], poc: ['http://www.exploit-db.com/exploits/20605/'] };
  assert.deepEqual([...vm.runInContext('entrySources(twin)', context)], ['EDB'], 'nor does its other address count as another site');
});

test('a reference is listed once in a result and a snapshot is never lost', async t => {
  const { context } = startPage(t, { trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  const original = 'http://example.org/poc.html', snapshot = `https://web.archive.org/web/20261021100000/${original}`;
  const vendor = 'http://example.org/advisory';
  vm.runInContext("state.advisoryOpen.add('CVE-2026-1234')", context);
  for (const [exploit, references, shown] of [
    [original, [[snapshot, []]], [[snapshot, '', '']]],
    [snapshot, [[original, []], [snapshot, []]], []],
    [original, [[vendor, ['Reference']], ['https://www.example.org/advisory/', ['Vendor Advisory']]], [[vendor, 'Reference, Vendor Advisory', 'Vendor']]],
    [original, [['https://lists.example.org/a%40b/1', []], ['https://lists.example.org/a@b/1', []]], [['https://lists.example.org/a%40b/1', '', '']]]
  ]) {
    Object.assign(context, { entry: { cve: 'CVE-2026-1234', desc: 'Flaw.', poc: [exploit] }, references });
    const html = vm.runInContext("metadata = { 'CVE-2026-1234': { advisories: references } }; resultRow(entry)", context);
    const left = html.slice(0, html.lastIndexOf('</div>\n  <div>'));
    assert.deepEqual([...left.matchAll(/class="poc-name"><a href="([^"]*)"[^>]*>[^<]*<\/a><\/span>(?:<span class="poc-tag" title="([^"]*)">([^<]*)<)?/g)]
      .map(([, url, tags = '', tag = '']) => [url, tags, tag]), shown);
  }
  context.both = [original, snapshot];
  assert.equal(vm.runInContext("entryLinks({ poc: both }).length", context), 2);
  assert.equal(vm.runInContext("entryLinks({ poc: both.reverse() }).length", context), 1);
});

test('a likelihood is never rounded to a certainty in a result', async t => {
  const { context } = startPage(t, { trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  context.entry = { cve: 'CVE-2026-1234', desc: 'Flaw.', poc: ['https://github.com/owner/poc'] };
  for (const [scores, shown, rank] of [[[0.99999, 1], '99%', '99th'], [[0.9431, 0.99], '94%', '99th'], [[0.0012, 0.12], '0.1%', '12th'], [[0.0012, 0.125], '0.1%', '13th']]) {
    context.scores = scores;
    const html = vm.runInContext("epss = { 'CVE-2026-1234': scores }; resultRow(entry)", context);
    assert.match(html, new RegExp(`${rank} percentile">EPSS ${shown.replace('.', '\\.')}</span>`), String(scores));
  }
});

test('a description that is the title is printed once in a result', async t => {
  const { context } = startPage(t, { trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  for (const [desc, shown] of [['Exchange Server Flaw.', 0], ['Exchange Server  Flaw\n', 0], ['Exchange Server Flaw in OWA.', 1]]) {
    context.entry = { cve: 'CVE-2021-26855', title: 'Exchange Server Flaw', desc, poc: ['https://github.com/owner/poc'] };
    const html = vm.runInContext('resultRow(entry)', context);
    assert.equal((html.match(/class="result-desc"/g) || []).length, shown, desc);
    assert.equal((html.match(/data-toggle-desc/g) || []).length, shown, desc);
    assert.match(html, /<p class="result-title">Exchange Server Flaw<\/p>/);
  }
  // Nothing is known of either: no title, and an empty description says so by its absence.
  context.entry = { cve: 'CVE-2021-26855', desc: '', poc: ['https://github.com/owner/poc'] };
  assert.doesNotMatch(vm.runInContext('resultRow(entry)', context), /result-desc|result-title/);
});

test('a source is told by its exact repository, and only what the index collects is vouched for', async t => {
  const { context } = startPage(t, { trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  const shown = (url, artifact) => {
    Object.assign(context, { url, artifact });
    const html = vm.runInContext('pocRow(url, artifact)', context);
    assert.match(html, /<span class="poc-name"><a [^>]*>(?:<span[^>]*>)?[^<]/, `${url} has a name`);
    return [/rel="([^"]*)"/.exec(html)[1], (/class="poc-tag"[^>]*>([^<]*)</.exec(html) || [, ''])[1]];
  };
  const template = 'nuclei-templates/blob/main/http/cves/2026/CVE-2026-1234.yaml';
  const module = 'rapid7/metasploit-framework/master/modules/exploits/linux/http/widget.rb';
  for (const [url, artifact, rel, tag] of [
    [`https://github.com/projectdiscovery/${template}`, true, 'noopener', 'Nuclei'],
    [`https://github.com/projectdiscovery/${template}`, false, 'nofollow noopener', 'Nuclei'],
    [`https://github.com/someone/${template}`, false, 'nofollow noopener', ''],
    [`https://github.com/someone/${template}`, true, 'noopener', 'someone'],
    [`https://raw.githubusercontent.com/${module}`, false, 'nofollow noopener', 'Metasploit'],
    [`https://github.com/someone/mirror/blob/main/${module}`, false, 'nofollow noopener', ''],
    ['https://www.exploit-db.com/exploits/50592', true, 'noopener', 'Exploit-DB'],
    ['https://example.org/exploit-db.com/exploits/50592', false, 'nofollow noopener', ''],
    ['https://github.com/projectdiscovery/nuclei-templates/issues/37', false, 'nofollow noopener', ''],
    ['https://github.com/vulhub/vulhub/tree/master', false, 'nofollow noopener', 'Vulhub'],
    ['https://github.com/advisories/GHSA-7f33-f4f5-xwgw/', false, 'nofollow noopener', 'GHSA'],
    ['https://github.com/GHSA-tools/demo', false, 'nofollow noopener', ''],
    // An escape that does not decode is no reason to lose the results.
    ['https://github.com/Zan8in/afrog/blob/main/demo%FF.yaml', false, 'nofollow noopener', 'afrog']
  ]) assert.deepEqual(shown(url, artifact), [rel, tag], `${url} ${artifact}`);
});

test('a file keeps its folder when another of its repository has its name', async t => {
  const { context } = startPage(t, { trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  const modules = 'https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits';
  const templates = 'https://github.com/projectdiscovery/nuclei-templates/blob/main';
  const research = 'https://github.com/google/security-research/blob/master/pocs';
  const collected = 'https://github.com/helloexp/0day/tree/master';
  // The folder a small screen leaves out, and the name every screen shows.
  const names = entry => {
    context.entry = { cve: 'CVE-2003-0201', desc: 'Flaw.', ...entry };
    const html = vm.runInContext('resultRow(entry)', context);
    // Nothing is measured, so nothing takes room beside the names.
    assert.doesNotMatch(html, /poc-stars|poc-age/);
    return [...html.matchAll(/class="poc-name"><a [^>]*>(?:<span class="poc-folder">([^<]*)<\/span>)?([^<]*)</g)].map(([, folder = '', name]) => [folder, name]).sort();
  };
  assert.deepEqual(names({ msf: [`${modules}/linux/samba/trans2open.rb`, `${modules}/osx/samba/trans2open.rb`, `${modules}/linux/samba/other.rb/`] }),
    [['', 'exploits/linux/samba/trans2open'], ['', 'exploits/osx/samba/trans2open'], ['exploits/linux/samba/', 'other']]);
  assert.deepEqual(names({ collections: [`${research}/linux/README.md#L10`, `${research}/windows/README.md#L20`] }),
    [['', 'linux/README.md'], ['', 'windows/README.md']]);
  assert.deepEqual(names({ nuclei: [`${templates}/http/one.yaml`, `${templates}/dast/one.yaml`, `${templates}/http/two.yaml`], poc: ['https://github.com/owner/two.yaml'] }),
    [['', 'dast/one.yaml'], ['', 'http/one.yaml'], ['', 'owner/two.yaml'], ['', 'two.yaml']]);
  assert.deepEqual(names({ collections: [`https://web.archive.org/web/20250102030405/${collected}/one/CVE-2003-0201`, `${collected}/two/CVE-2003-0201`] }),
    [['', 'one/CVE-2003-0201'], ['', 'two/CVE-2003-0201']]);
});

test('an empty search says what it looked for and whether filters narrowed it', async t => {
  const entries = [{ cve: 'CVE-2026-1234', desc: 'widget', poc: ['https://github.com/owner/poc'] }];
  for (const [search, status, message] of [
    ['?q=absent', '0 CVEs', 'No CVE with a public exploit for absent.'],
    ['?q=widget&src=msf', '0 CVEs', 'No CVE for widget matches these filters.'],
    // Both name the word that was searched, not the one that was typed.
    ['?q=wdiget&src=msf', '0 CVEs for widget', 'No CVE for widget matches these filters.'],
    ['?src=msf', '0 CVEs', 'No CVE matches these filters.']
  ]) {
    const { elements, context } = startPage(t, { search, entries, trending: new Promise(() => {}) });
    await until(context, 'wordIndex.ready');
    await new Promise(setImmediate);
    assert.equal(elements.get('[data-status]').textContent, status, search);
    assert.equal(elements.get('[data-results]').innerHTML, `<p class="empty">${message}</p>`, search);
  }
});

test('a description offers its full text whenever its width cuts it', async t => {
  const { elements, context, windowEvents } = startPage(t, { trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  const button = { hidden: false };
  const desc = { classList: { contains: () => desc.open }, open: false, scrollHeight: 60, clientHeight: 60 };
  elements.get('[data-results]').querySelectorAll = () => [{ querySelector: selector => selector === '.expander' ? button : desc }];
  vm.runInContext('pruneExpanders()', context);
  assert.equal(button.hidden, true);
  for (const [height, open, hidden] of [[120, false, false], [60, false, true], [60, true, false]]) {
    Object.assign(desc, { scrollHeight: height, open });
    windowEvents.get('resize')();
    assert.equal(button.hidden, hidden, `${height} ${open}`);
  }
});

test('one file saved at two commits is told apart by them', async t => {
  const { context } = startPage(t, { trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  const repo = 'https://github.com/owner/poc';
  const names = files => {
    context.record = { files: files.map(file => savedFile(file)) };
    const html = vm.runInContext(`archives = { ${JSON.stringify(repo)}: record }; sourceFiles(${JSON.stringify(repo)}, 'poc')`, context);
    return [...html.matchAll(/aria-label="([^"]*) of poc, [^"]*">(?:<span>([^<]*)<\/span> )?([^<]+)<\/a>/g)]
      .map(([, spoken, commit = '', name]) => [spoken, commit, name]);
  };
  const other = 'f'.repeat(40);
  // A name read aloud starts with what is shown.
  assert.deepEqual(names([rawFile('poc.py'), rawFile('poc.py', 'owner/poc', other)]),
    [['0123456 poc.py', '0123456', 'poc.py'], ['fffffff poc.py', 'fffffff', 'poc.py']]);
  assert.deepEqual(names([rawFile('poc.py'), rawFile('run.sh', 'owner/poc', other)]),
    [['poc.py at commit 0123456', '', 'poc.py'], ['run.sh at commit fffffff', '', 'run.sh']]);
});

test('saved files must be captures of the linked page\'s own files', async t => {
  const { context } = startPage(t, { trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  const disclosed = (parent, files) => {
    context.record = { files };
    return vm.runInContext(`archives = { ${JSON.stringify(parent)}: record }; sourceFiles(${JSON.stringify(parent)}, 'label')`, context);
  };
  const repo = 'https://github.com/owner/poc';
  const good = savedFile(rawFile('poc.py'));
  const stamp = good.timestamp;
  // GitHub names repositories without regard to case or a .git suffix.
  for (const parent of [repo, 'https://github.com/Owner/POC.git', 'https://www.github.com/owner/poc/blob/main/README.md']) {
    assert.match(disclosed(parent, [good]), /1 file<\/summary>/, parent);
  }
  for (const file of [
    savedFile(rawFile('poc.py', 'owner/other')),
    savedFile(rawFile('poc.py', 'other/poc')),
    savedFile(rawFile('poc.py', 'owner/poc', 'main')),
    savedFile(rawFile('poc.py', 'owner/poc', COMMIT.slice(1))),
    savedFile(rawFile('poc.py', 'owner/poc', COMMIT.toUpperCase())),
    // A dot segment would open another repository's file.
    savedFile(rawFile(`../../other/poc/${COMMIT}/poc.py`)),
    savedFile(rawFile('%2e%2E/poc.py')),
    savedFile(rawFile('./poc.py')),
    savedFile(rawFile('src//poc.py')),
    savedFile(rawFile('poc.py?token=1')),
    savedFile(rawFile('poc.py#L1')),
    savedFile(`http://raw.githubusercontent.com/owner/poc/${COMMIT}/poc.py`),
    savedFile(`https://raw.githubusercontent.com.example/owner/poc/${COMMIT}/poc.py`),
    savedFile(`https://gist.githubusercontent.com/owner/poc/raw/${COMMIT}/poc.py`),
    savedFile(`https://github.com/owner/poc/blob/${COMMIT}/poc.py`),
    savedFile(`https://example.com/owner/poc/${COMMIT}/poc.py`),
    savedFile('https://hackerone.com/reports/123456.json'),
    // An archive link is never saved again.
    savedFile(good.url),
    { ...good, url: savedFile(rawFile('other.py')).url },
    { ...good, url: `https://web.archive.org/web/${stamp}/https://example.com/owner/poc/${COMMIT}/poc.py` },
    { ...good, timestamp: '20261022161014' },
    { ...good, timestamp: Number(stamp) },
    { ...good, url: `https://web.archive.org/web/${stamp}id_/${good.original}` },
    { ...good, url: `https://web.archive.org/web/*/${good.original}` },
    { ...good, url: `http://web.archive.org/web/${stamp}/${good.original}` },
    { ...good, url: `https://web.archive.org/web/20250230093000/${good.original}`, timestamp: '20250230093000' },
    { url: good.url, timestamp: stamp },
    good.url, null, [good]
  ]) {
    assert.equal(disclosed(repo, [file]), '', JSON.stringify(file));
  }
  for (const files of [good, 'files', null, {}]) assert.equal(disclosed(repo, files), '', JSON.stringify(files));
  // Advisories, gists, other hosts and files themselves hold no repository files.
  for (const parent of ['https://github.com/owner/poc/security/advisories/GHSA-1234-5678-9abc', 'https://gist.github.com/owner/0123',
    'https://example.com/owner/poc', rawFile('poc.py', 'owner/poc', 'main'), rawFile(`../../other/poc/${COMMIT}/poc.py`)]) {
    assert.equal(disclosed(parent, [good]), '', parent);
  }
  // A HackerOne report holds its own report JSON and nothing else.
  const json = savedFile('https://hackerone.com/reports/123456.json');
  for (const parent of ['https://hackerone.com/reports/123456', 'https://www.hackerone.com/reports/123456/',
    'https://hackerone.com/reports/123456?subject=x']) {
    assert.match(disclosed(parent, [json]), /1 file<\/summary>/, parent);
  }
  for (const [parent, file] of [
    ['https://hackerone.com/reports/123456', savedFile('https://hackerone.com/reports/654321.json')],
    ['https://hackerone.com/reports/123456', savedFile('https://hackerone.example/reports/123456.json')],
    ['https://hackerone.com/reports/123456', savedFile('https://hackerone.com/reports/123456')],
    ['https://hackerone.com/reports/123456', savedFile('https://hackerone.com/reports/123456.json?x=1')],
    ['https://hackerone.com/reports/123456', good],
    ['https://hackerone.com/reports/123456.json', json],
    ['https://hackerone.com/bugs?report_id=123456', json],
    ['https://example.com/reports/123456', json]
  ]) {
    assert.equal(disclosed(parent, [file]), '', `${parent} ${JSON.stringify(file)}`);
  }
});

test('saved file names, links and labels are escaped', async t => {
  const { context } = startPage(t, { trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  const repo = 'https://github.com/owner/poc';
  const odd = savedFile(rawFile("x%22%3E%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E/it's.py"));
  context.record = { files: [odd, savedFile(rawFile('100%.py'))] };
  const html = vm.runInContext(`archives = { ${JSON.stringify(repo)}: record }; sourceFiles(${JSON.stringify(repo)}, '<b>"label"</b>')`, context);
  assert.ok(html.includes(`<a href="${odd.url.replace("'", '&#39;')}" target="_blank"`));
  assert.ok(html.includes('aria-label="x&quot;&gt;&lt;img src=x onerror=alert(1)&gt;/it&#39;s.py at commit 0123456 of ' +
    '&lt;b&gt;&quot;label&quot;&lt;/b&gt;, Wayback Machine capture 2026-10-22 16:10 UTC">' +
    'x&quot;&gt;&lt;img src=x onerror=alert(1)&gt;/it&#39;s.py</a>'));
  assert.ok(html.includes('aria-label="2 files saved from &lt;b&gt;&quot;label&quot;&lt;/b&gt;"'));
  // A malformed escape is shown as written.
  assert.ok(html.includes('>100%.py</a>'));
  assert.doesNotMatch(html, /<img|<b>|"label"/);
});

test('an archived fallback discloses its original\'s saved files and no file repeats a row', async t => {
  const original = 'https://github.com/owner/gone-poc';
  const fallback = `https://web.archive.org/web/20240101120000/${original}`;
  const exploit = savedFile(rawFile('exploit.c', 'owner/gone-poc'));
  const repo = 'https://github.com/owner/poc';
  const listed = savedFile(rawFile('poc.py'));
  const helper = savedFile(rawFile('helper.py'));
  const entries = [{ cve: 'CVE-2026-1000', desc: 'widget', poc: [fallback, repo, listed.original] }];
  const archives = {
    [original]: { url: fallback, timestamp: '20240101120000', files: [exploit] },
    [repo]: { files: [listed, helper] },
    [listed.original]: { url: listed.url, timestamp: listed.timestamp }
  };
  const { elements } = startPage(t, { search: '?q=widget', entries, archives, trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  const html = elements.get('[data-results]').innerHTML;
  assert.equal(exploits(html).length, 3);
  assert.ok(html.includes('<div class="poc-archive"><span class="wayback is-archived" title="Wayback Machine page snapshot captured ' +
    '2024-01-01 12:00 UTC, linked in place of the original" aria-hidden="true">archived</span>' +
    `<details class="sources" style="--files:1" data-sources="${fallback}"><summary`));
  assert.ok(html.includes(`<a href="${exploit.url}" target="_blank" rel="nofollow noopener" ` +
    'title="Wayback Machine capture of exploit.c at commit 0123456, 2026-10-22 16:10 UTC" ' +
    'aria-label="exploit.c at commit 0123456 of owner/gone-poc, Wayback Machine capture 2026-10-22 16:10 UTC">exploit.c</a>'));
  // The lost original is never linked, and no capture is looked up again.
  assert.ok(!html.includes(`href="${original}"`));
  assert.doesNotMatch(html, /\/web\/\*\/https:\/\/(?:web\.archive\.org|raw\.githubusercontent\.com)/);
  // poc.py has a row and a snapshot of its own, so its page discloses only helper.py.
  assert.ok(html.includes('aria-label="1 file saved from owner/poc">1 file</summary>'));
  assert.ok(html.includes(`<a href="${helper.url}"`));
  assert.ok(html.includes(`<a class="wayback is-snapshot" href="${listed.url}"`));
  assert.equal(html.split(`href="${listed.url}"`).length, 2);
});

test('a pinned raw fallback discloses its sibling files once and stays one PoC', async t => {
  const primary = savedFile(rawFile('poc.py'));
  const helper = savedFile(rawFile('helper.py'));
  const readme = savedFile(rawFile('README.md'));
  const unrelated = savedFile(rawFile('helper.py', 'other/poc'));
  const traversal = savedFile(rawFile(`../../other/poc/${COMMIT}/poc.py`));
  const archives = { [primary.original]: { url: primary.url, timestamp: primary.timestamp,
    files: [primary, helper, readme, unrelated, traversal] } };
  for (const poc of [primary.original, primary.url]) {
    const entries = [{ cve: 'CVE-2026-1234', desc: 'widget', poc: [poc] }];
    const { elements } = startPage(t, { search: '?q=widget', entries, archives, trending: new Promise(() => {}) });
    await new Promise(setImmediate);
    const html = elements.get('[data-results]').innerHTML;
    assert.deepEqual(exploits(html), [poc]);
    assert.ok(html.includes(`<details class="sources" style="--files:2" data-sources="${poc}"><summary`), poc);
    for (const file of [helper, readme]) assert.ok(html.includes(`<a href="${file.url}" target="_blank"`), poc);
    assert.equal(html.split(`href="${primary.url}"`).length, 2, poc);
    for (const file of [unrelated, traversal]) assert.ok(!html.includes(file.url), poc);
  }
});

test('an open saved-files list stays open while results re-render', async t => {
  const repo = 'https://github.com/owner/poc';
  const entries = [{ cve: 'CVE-2026-1234', desc: 'widget', poc: [repo] }];
  const { context, elements } = startPage(t, { search: '?q=widget', entries, trending: new Promise(() => {}),
    archives: { [repo]: { files: [savedFile(rawFile('poc.py'))] } } });
  await new Promise(setImmediate);
  const results = () => elements.get('[data-results]').innerHTML;
  const toggle = (open, matches = true) => vm.runInContext('rememberSources({ target: { matches: () => ' + matches +
    `, open: ${open}, dataset: { sources: ${JSON.stringify(repo)} } } }); renderResults(null);`, context);
  assert.ok(results().includes(`data-sources="${repo}"><summary`));
  toggle(true);
  assert.ok(results().includes(`data-sources="${repo}" open><summary`));
  // A toggle elsewhere changes nothing.
  toggle(false, false);
  assert.ok(results().includes(`data-sources="${repo}" open><summary`));
  toggle(false);
  assert.ok(results().includes(`data-sources="${repo}"><summary`));
});

test('late or failed archive data never blocks search, reorders results or drops retained scopes', async t => {
  let finishArchives;
  const archives = new Promise(resolve => { finishArchives = resolve; });
  const entries = ['CVE-2025-1234', 'CVE-2024-1234'].map(cve => ({ cve, desc: 'widget', poc: [`https://github.com/owner/${cve}`] }));
  const { context, elements } = startPage(t, { search: '?q=widget', entries, archives, trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  const results = () => elements.get('[data-results]').innerHTML;
  const ids = () => resultIds(results());
  assert.deepEqual(ids(), ['CVE-2025-1234', 'CVE-2024-1234']);
  assert.equal(results().match(/class="wayback is-lookup"/g).length, 2);
  const status = elements.get('[data-status]').textContent;
  const original = 'https://github.com/owner/CVE-2024-1234';
  const snapshot = `https://web.archive.org/web/20251021093000/${original}`;
  const saved = savedFile(rawFile('poc.py', 'owner/CVE-2024-1234'));
  finishArchives({ [original]: { url: snapshot, timestamp: '20251021093000', files: [saved] } });
  await new Promise(setImmediate);
  assert.deepEqual(ids(), ['CVE-2025-1234', 'CVE-2024-1234']);
  assert.ok(results().includes(`class="wayback is-snapshot" href="${snapshot}"`));
  assert.ok(results().includes(`<a href="${saved.url}"`));
  assert.equal(elements.get('[data-status]').textContent, status);
  // A failed refresh keeps existing enrichment. An invalid replacement keeps
  // failed scopes, but a files-only row still removes the omitted page scope.
  for (const [at, failure] of ['error', 'malformed', 'bad capture', 'bad file'].entries()) {
    const feed = { generated: `2026-10-21T1${at}:00:00Z`, with_pocs: 2, total_cves: 2, items: [], landed: [] };
    context.fetch = async url => {
      const file = url.split('?')[0];
      if (file === '/archives.json' && failure === 'error') throw new Error('Unavailable');
      return { ok: true, json: async () => file === '/trending_poc.json' ? feed : file === '/CVE_list.json' ? entries
        : file === '/archives.json' ? failure === 'bad capture' ? { [original]: { url: 'not-a-capture', timestamp: 'bad' } }
          : failure === 'bad file' ? { [original]: { files: [{ original: saved.original, url: 'not-a-capture' }] } }
          : [] : {} };
    };
    assert.equal(await within(vm.runInContext('refreshData(true)', context)), true);
    await new Promise(setImmediate);
    assert.deepEqual(ids(), ['CVE-2025-1234', 'CVE-2024-1234']);
    assert.equal(results().includes(`class="wayback is-snapshot" href="${snapshot}"`), failure !== 'bad file', failure);
    assert.ok(results().includes(`<a href="${saved.url}"`), failure);
    assert.equal(elements.get('[data-notices]').hidden, true);
  }
});

test('a failed archive download retries when the feed has not changed', async t => {
  const feed = { generated: '2026-10-21T10:00:00Z', with_pocs: 1, total_cves: 1, items: [], landed: [] };
  const { context, elements } = startPage(t, { search: '?q=widget', trending: feed, archivesError: true });
  await new Promise(setImmediate);
  const repo = 'https://github.com/owner/poc';
  const snapshot = `https://web.archive.org/web/20261021120000/${repo}`;
  let downloads = 0;
  context.fetch = async url => {
    const file = url.split('?')[0];
    if (file === '/archives.json') downloads++;
    return { ok: true, json: async () => file === '/trending_poc.json' ? feed
      : file === '/archives.json' ? { [repo]: { url: snapshot, timestamp: '20261021120000' } } : {} };
  };
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), false);
  await new Promise(setImmediate);
  assert.equal(downloads, 1);
  assert.match(elements.get('[data-results]').innerHTML, /class="wayback is-snapshot"/);
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), false);
  assert.equal(downloads, 1);
});

test('a malformed archive response keeps the working map and retries', async t => {
  const feed = { generated: '2026-10-21T10:00:00Z', with_pocs: 1, total_cves: 1, items: [], landed: [] };
  const { context } = startPage(t, { trending: feed, archivesError: true });
  await new Promise(setImmediate);
  const repo = 'https://github.com/owner/poc';
  const snapshot = `https://web.archive.org/web/20261021120000/${repo}`;
  let downloads = 0;
  context.fetch = async url => {
    const file = url.split('?')[0];
    if (file === '/archives.json') downloads++;
    return { ok: true, json: async () => file === '/trending_poc.json' ? feed
      : file === '/archives.json' ? downloads === 1 ? { error: { message: 'unavailable' } }
        : { [repo]: { url: snapshot, timestamp: '20261021120000' } } : {} };
  };
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), false);
  await new Promise(setImmediate);
  assert.equal(downloads, 1);
  assert.equal(vm.runInContext(`confirmedSnapshot(${JSON.stringify(repo)}, 'CVE-2026-1234')`, context), null);
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), false);
  await new Promise(setImmediate);
  assert.equal(downloads, 2);
  assert.ok(vm.runInContext(`confirmedSnapshot(${JSON.stringify(repo)}, 'CVE-2026-1234')`, context));
});

test('a mixed archive refresh updates valid rows, retains invalid replacements and retries', async t => {
  const original = { generated: '2026-10-21T10:00:00Z', with_pocs: 3, total_cves: 3, items: [], landed: [] };
  const feed = { ...original, generated: '2026-10-21T11:00:00Z' };
  const [fresh, preserved, missing] = ['fresh', 'preserved', 'missing'].map(name => `https://github.com/owner/${name}`);
  const capture = (url, stamp) => ({ url: `https://web.archive.org/web/${stamp}/${url}`, timestamp: stamp });
  const old = capture(preserved, '20261021090000');
  old.files = [savedFile(rawFile('poc.py', 'owner/preserved'))];
  const entries = [fresh, preserved, missing].map((url, index) => ({
    cve: `CVE-2026-${1234 + index}`, desc: 'widget', poc: [url]
  }));
  const { context } = startPage(t, { search: '?q=widget', entries, trending: original,
    archives: { [fresh]: capture(fresh, '20261021090000'), [preserved]: old } });
  await new Promise(setImmediate);

  const next = capture(fresh, '20261021110000');
  let downloaded = 0;
  let archiveData = {
    [fresh]: next,
    [preserved]: capture('https://github.com/owner/other', '20261021110000'),
    [missing]: { url: 'not-a-capture', timestamp: 'bad',
      files: [savedFile(rawFile('poc.py', 'owner/missing'))] }
  };
  context.fetch = async url => {
    const file = url.split('?')[0];
    if (file === '/archives.json') downloaded++;
    return { ok: true, json: async () => file === '/trending_poc.json' ? feed
      : file === '/CVE_list.json' ? entries : file === '/archives.json' ? archiveData : {} };
  };
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), true);
  await new Promise(setImmediate);
  const shown = url => vm.runInContext(`confirmedSnapshot(${JSON.stringify(url)})?.url || null`, context);
  assert.equal(shown(fresh), next.url);
  assert.equal(shown(preserved), old.url);
  assert.equal(vm.runInContext(`savedFiles(${JSON.stringify(preserved)}).length`, context), 1);
  assert.equal(shown(missing), null);
  assert.equal(vm.runInContext(`savedFiles(${JSON.stringify(missing)}).length`, context), 1);
  assert.equal(vm.runInContext('archiveLoadedEpoch === dataEpoch', context), false);

  archiveData = { [fresh]: next, [preserved]: capture(preserved, '20261021120000'),
    [missing]: capture(missing, '20261021120000') };
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), false);
  await new Promise(setImmediate);
  assert.equal(downloaded, 2);
  assert.equal(shown(preserved), archiveData[preserved].url);
  assert.equal(shown(missing), archiveData[missing].url);
  assert.equal(vm.runInContext('archiveLoadedEpoch === dataEpoch', context), true);
});

test('a malformed archive replacement does not restore revoked CVE associations', async t => {
  const { context } = startPage(t, { trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  const repo = 'https://github.com/owner/poc';
  const saved = { ...savedFile(rawFile('poc.py')), cves: ['CVE-2026-1234'] };
  const previous = { [repo]: { url: `https://web.archive.org/web/20261021120000/${repo}`,
    timestamp: '20261021120000', cves: ['CVE-2026-1234'], files: [saved] } };
  const check = replacement => {
    context.previous = previous;
    context.replacement = { [repo]: replacement };
    return vm.runInContext('archives = checkedArchivePayload(replacement, previous).rows; ' +
      `[
        !!confirmedSnapshot(${JSON.stringify(repo)}, 'CVE-2026-1234'),
        savedFiles(${JSON.stringify(repo)}, 'CVE-2026-1234').length,
        checkedArchivePayload(replacement, previous).complete
      ]`, context);
  };
  const malformed = { url: 'not-a-capture', timestamp: 'bad' };
  assert.deepEqual(Array.from(check({ ...malformed, cves: ['CVE-2026-5678'], files: [] })), [false, 0, false]);
  assert.deepEqual(Array.from(check({ ...malformed, cves: ['CVE-2026-1234'],
    files: [{ ...saved, url: 'not-a-capture', cves: ['CVE-2026-5678'] }] })), [true, 0, false]);
  assert.deepEqual(Array.from(check({ ...malformed, cves: ['CVE-2026-1234'], files: [] })), [true, 0, false]);
  assert.deepEqual(Array.from(check({ ...malformed, cves: ['CVE-2026-1234'],
    files: [{ ...saved, url: 'not-a-capture' }] })), [true, 1, false]);
  assert.deepEqual(Array.from(check(null)), [true, 1, false]);
});

test('a partial archive response replaces valid file scopes and keeps only failed scopes', async t => {
  const { context } = startPage(t, { trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  const repo = 'https://github.com/owner/poc';
  const cves = ['CVE-2026-1234', 'CVE-2026-5678'];
  const oldA = { ...savedFile(rawFile('a.py'), '20261022160000'), cves };
  const newA = { ...savedFile(oldA.original, '20261021120000'), cves };
  const oldB = { ...savedFile(rawFile('b.py'), '20261022160000'), cves };
  const broken = file => ({ ...file, url: 'not-a-capture', timestamp: '20261023120000' });
  context.previous = { [repo]: { files: [oldA, oldB, { ...oldB, cves: [...cves].reverse() }] } };
  context.replacement = { [repo]: { files: [newA, broken(newA), broken(oldB)] } };
  const result = vm.runInContext('checkedArchivePayload(replacement, previous)', context);
  assert.equal(result.complete, false);
  assert.equal(result.rows[repo].files.length, 2);
  assert.equal(result.rows[repo].files[0].url, newA.url);
  assert.equal(result.rows[repo].files[1].url, oldB.url);
  vm.runInContext('archives = checkedArchivePayload(replacement, previous).rows', context);
  const shown = Array.from(vm.runInContext(`savedFiles(${JSON.stringify(repo)}, 'CVE-2026-1234')`, context),
    file => file.capture.url);
  assert.deepEqual(shown, [newA.url, oldB.url]);
});

test('a files-only archive replacement cannot revive a previous page snapshot', async t => {
  const { context } = startPage(t, { trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  const repo = 'https://github.com/owner/poc';
  const oldFile = savedFile(rawFile('old.py'));
  const nextFile = savedFile(rawFile('next.py'), '20261023120000');
  context.previous = { [repo]: {
    url: `https://web.archive.org/web/20261021120000/${repo}`,
    timestamp: '20261021120000',
    cves: ['CVE-2026-1234'],
    files: [oldFile]
  } };
  context.replacement = { [repo]: {
    files: [nextFile, { ...oldFile, url: 'not-a-capture' }]
  } };
  const result = vm.runInContext('checkedArchivePayload(replacement, previous)', context);
  assert.equal(result.complete, false);
  assert.equal('url' in result.rows[repo], false);
  assert.deepEqual(Array.from(result.rows[repo].files, file => file.url), [nextFile.url, oldFile.url]);
  vm.runInContext('archives = checkedArchivePayload(replacement, previous).rows', context);
  assert.equal(vm.runInContext(`confirmedSnapshot(${JSON.stringify(repo)}, 'CVE-2026-1234')`, context), null);

  context.replacement = { [repo]: {
    files: [{ ...oldFile, url: 'not-a-capture' }]
  } };
  const malformed = vm.runInContext('checkedArchivePayload(replacement, previous)', context);
  assert.equal(malformed.complete, false);
  assert.equal('url' in malformed.rows[repo], false);
  assert.deepEqual(Array.from(malformed.rows[repo].files, file => file.url), [oldFile.url]);
});

test('a rejected new archive row stays a lookup without retrying the same publication', async t => {
  const original = { generated: '2026-10-21T10:00:00Z', with_pocs: 1, total_cves: 1, items: [], landed: [] };
  const feed = { ...original, generated: '2026-10-21T11:00:00Z' };
  const repo = 'https://example.com/blog/post';
  const entries = [{ cve: 'CVE-2026-1234', desc: 'widget', poc: [repo] }];
  const { context } = startPage(t, { search: '?q=widget', entries, trending: original });
  await new Promise(setImmediate);
  let downloaded = 0;
  context.fetch = async url => {
    const file = url.split('?')[0];
    if (file === '/archives.json') downloaded++;
    return { ok: true, json: async () => file === '/trending_poc.json' ? feed
      : file === '/CVE_list.json' ? entries : file === '/archives.json'
        ? { [repo]: { url: `https://web.archive.org/web/20261021120000/${repo}/`, timestamp: '20261021120000' } }
        : {} };
  };
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), true);
  await new Promise(setImmediate);
  assert.equal(vm.runInContext(`confirmedSnapshot(${JSON.stringify(repo)})`, context), null);
  assert.equal(vm.runInContext('archiveLoadedEpoch === dataEpoch', context), true);
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), false);
  assert.equal(downloaded, 1);
});

test('late data leaves the homepage alone while nothing is searched', async t => {
  for (const search of ['', '?q=x']) {
    const late = {};
    const pending = Object.fromEntries(['/advisories.json', '/repo_meta.json', '/epss.json', '/nuclei.json', '/cvss.json', '/archives.json']
      .map(file => [file, new Promise(resolve => { late[file] = resolve; })]));
    const entries = [{ cve: 'CVE-2026-1234', desc: 'x widget', poc: ['https://github.com/owner/poc'] }];
    const { elements, context } = startPage(t, { search, fetchImpl: async url => ({ ok: true, json: async () =>
      url === '/CVE_list.json' ? entries : url === '/trending_poc.json' ? new Promise(() => {}) : pending[url] || {} }) });
    await until(context, 'state.ready');
    const data = { '/advisories.json': { 'CVE-2026-1234': [['https://example.org/advisory', []]] },
      '/repo_meta.json': { 'owner/poc': [3, '2026-10-21'] }, '/epss.json': { 'CVE-2026-1234': [0.5, 0.9] },
      '/nuclei.json': {}, '/cvss.json': { 'CVE-2026-1234': [['3.1', 9.8, 'CRITICAL', '', 'nvd@nist.gov', 'Primary']] },
      '/archives.json': {} };
    for (const [file, finish] of Object.entries(late)) {
      finish(data[file]);
      for (let turn = 0; turn < 5; turn++) await new Promise(setImmediate);
      assert.equal(elements.get('[data-trending]').hidden, false, `${search} ${file}`);
      assert.equal(elements.get('[data-results]').hidden, true, `${search} ${file}`);
    }
    assert.equal(elements.get('[data-trend-rows]').innerHTML, '<a href="/CVE-2026-1234">Prerendered PoC</a>');
  }
});

test('a match is marked where it stands, whatever its letters do in lower case', async t => {
  const cases = [
    ['di', 'BİLGİ DİSK Yönetimi', 'BİLGİ <mark>Dİ</mark>SK Yönetimi'],
    ['İzmir', 'İzmir <Belediyesi>', '<mark>İzmir</mark> &lt;Belediyesi&gt;'],
    ['widget', 'İİ 😀 Widget & more', 'İİ 😀 <mark>Widget</mark> &amp; more'],
    ['widget', 'A <b>Widget</b>', 'A &lt;b&gt;<mark>Widget</mark>&lt;/b&gt;'],
    // One match ends where the next begins, and the longest text wins.
    ['c++ 17', 'A C++17 parser', 'A <mark>C++</mark><mark>17</mark> parser'],
    ['libstdc++', 'GNU libstdc++ flaw', 'GNU <mark>libstdc++</mark> flaw'],
    ['log4j log4j-core', 'Apache log4j_core flaw', 'Apache <mark>log4j_core</mark> flaw'],
    ['foo-bar foobars', 'A foo-bars flaw', 'A <mark>foo-bars</mark> flaw'],
    ['log4j log4j++', 'A log4j++ flaw', 'A <mark>log4j++</mark> flaw']
  ];
  for (const [query, desc, expected] of cases) {
    const { elements, context } = startPage(t, { search: `?q=${encodeURIComponent(query)}`, trending: new Promise(() => {}),
      entries: [{ cve: 'CVE-2026-1234', desc, poc: ['https://example.org/poc'] }] });
    await until(context, 'wordIndex.ready');
    await new Promise(setImmediate);
    const shown = elements.get('[data-results]').innerHTML.match(/<p class="result-desc">([^]*?)<\/p>/);
    assert.equal(shown?.[1], expected, query);
  }
});

/** A list that keeps the elements painted into it, so that they can be found, clicked and focused. */
function paintedList(document) {
  let all = [];
  return {
    querySelectorAll: selector => all.filter(element => element.matches(selector)),
    set innerHTML(html) {
      document.activeElement = null;
      all = [];
      const open = [];
      for (const [, closing, tag, written] of html.matchAll(/<(\/?)(article|div|details|summary|a|button)\b([^>]*)>/g)) {
        if (closing) { open.pop(); continue; }
        const attributes = Object.fromEntries([...written.matchAll(/ ([\w-]+)(?:="([^"]*)")?/g)].map(([, name, value = '']) => [name, value]));
        const around = [...open];
        const element = {
          dataset: Object.fromEntries(Object.entries(attributes).filter(([name]) => name.startsWith('data-'))
            .map(([name, value]) => [name.slice(5).replace(/-(.)/g, (_, letter) => letter.toUpperCase()), value])),
          getAttribute: name => attributes[name] ?? null,
          matches: selector => selector.split(', ').some(part => part.startsWith('.') ? (attributes.class || '').split(' ').includes(part.slice(1))
            : part.startsWith('[') ? part.slice(1, -1) in attributes : part === tag),
          closest: selector => [...around, element].reverse().find(parent => parent.matches(selector)) || null,
          querySelectorAll: selector => all.filter(other => other.around.includes(element) && other.matches(selector)),
          querySelector: selector => element.querySelectorAll(selector)[0] || null,
          focus() { document.activeElement = element; },
          around
        };
        all.push(element);
        open.push(element);
      }
    }
  };
}

test('redrawing a list leaves the focus where it was', async t => {
  const { context, document } = startPage(t, { trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  const list = paintedList(document);
  const controls = () => list.querySelectorAll('a, button, summary');
  const redraw = (from, at, to, added = false) => {
    list.innerHTML = from;
    if (at !== null) controls()[at].focus();
    Object.assign(context, { list, html: to, added });
    vm.runInContext('paint(list, html, added)', context);
    return controls().indexOf(document.activeElement);
  };
  const link = href => `<a href="${href}">x</a>`;
  const button = data => `<button type="button" ${data}>x</button>`;
  const rows = link('/one') + link('/two') + link('/one') + button('data-poc="CVE-1"');
  // In place, though the same address stands higher up; moved; gone; never in the list.
  assert.equal(redraw(rows, 2, rows), 2);
  assert.equal(redraw(rows, 3, link('/new') + rows), 4);
  assert.equal(redraw(rows, 1, link('/one')), -1);
  assert.equal(redraw(rows, null, rows), -1);
  // The files saved of an exploit open from its own row.
  const files = name => `<details class="sources" data-sources="${name}"><summary>2 files</summary></details>`;
  assert.equal(redraw(files('a') + files('b'), 1, link('/new') + files('a') + files('b')), 2);
  // Late data adds a control to the first CVE, and the second lists the same exploit.
  const result = (cve, more = '') => `<article class="result-row">${link(cve)}${link('/one')}${more}</article>`;
  assert.equal(redraw(result('/CVE-1') + result('/CVE-2'), 3, result('/CVE-1', button('data-refs="CVE-1"')) + result('/CVE-2')), 4);
  // What a button adds takes the focus where it begins; late data around that button does not.
  const [before, after] = [link('/one') + button('data-more'), link('/one') + link('/two') + link('/three') + button('data-more')];
  assert.equal(redraw(before, 1, after, true), 1);
  assert.equal(redraw(before, 1, after), 3);
  // Another exploit lands above two CVEs that share one, and above two of one CVE.
  const landed = (...rows) => {
    context.rows = rows.map(([cve, repo]) => ({ cve, title: 'Flaw', page: `/${cve}`, url: `https://github.com/owner/${repo}`, kev: false }));
    return vm.runInContext("rows.map(row => trendRow(row, true)).join('')", context);
  };
  assert.equal(redraw(landed(['CVE-1', 'poc'], ['CVE-2', 'poc']), 3, landed(['CVE-3', 'new'], ['CVE-1', 'poc'], ['CVE-2', 'poc'])), 5);
  assert.equal(redraw(landed(['CVE-1', 'first'], ['CVE-1', 'second']), 2, landed(['CVE-3', 'new'], ['CVE-1', 'first'], ['CVE-1', 'second'])), 4);
});

test('what a button adds to the results takes the focus where it begins', async t => {
  const links = n => Array.from({ length: n }, (_, i) => `https://github.com/owner${i}/poc`);
  const entries = Array.from({ length: 60 }, (_, i) => ({ cve: `CVE-2026-${1000 + i}`, desc: 'widget', poc: links(i ? 1 : 8) }));
  const { context, document, elements } = startPage(t, { search: '?q=widget&sort=pocs', entries, trending: new Promise(() => {}) });
  await until(context, 'wordIndex.ready');
  await new Promise(setImmediate);
  context.list = paintedList(document);
  vm.runInContext('el.results = list; renderResults()', context);
  assert.equal(vm.runInContext('state.results[0].cve', context), 'CVE-2026-1000');
  const press = data => {
    const [button] = context.list.querySelectorAll(`[${data}]`);
    button.focus();
    elements.get('[data-results]').events.click({ target: button });
    return document.activeElement;
  };
  assert.equal(press('data-toggle-poc').getAttribute('href'), links(8)[5]);
  assert.equal(press('data-toggle-poc').dataset.togglePoc, 'CVE-2026-1000', 'closing the list keeps its button');
  assert.equal(press('data-more-results').getAttribute('href'), `/${vm.runInContext('state.results[50].cve', context)}`);
});

test('homepage rows with an impossible score or a malformed text field are refused', async t => {
  const row = { cve: 'CVE-2026-1234', url: 'https://github.com/owner/poc', page: '/CVE-2026-1234', kev: false };
  const feed = { generated: '2026-10-21T10:00:00Z', with_pocs: 1, total_cves: 1, items: [], landed: [{ ...row, title: 'First', cvss: 9.8 }] };
  const { context, elements } = startPage(t, { trending: feed });
  await until(context, 'indexMeta');
  const shown = elements.get('[data-trend-rows]').innerHTML;
  assert.match(shown, /<span>First<\/span>/);
  assert.match(shown, /<span class="score is-high">9\.8<\/span>/);
  const entries = [{ cve: 'CVE-2026-1234', desc: 'widget', poc: ['https://github.com/owner/poc'] }];
  const refresh = async (minute, change) => {
    const next = { ...feed, generated: `2026-10-21T11:${minute}:00Z`, landed: [{ ...row, title: 'Second', ...change }] };
    context.fetch = async url => ({ ok: true, json: async () => url.startsWith('/trending_poc.json') ? next
      : url.startsWith('/CVE_list.json') ? entries : {} });
    return within(vm.runInContext('refreshData(true)', context));
  };
  for (const [at, change] of [{ cvss: 11 }, { cvss: -1 }, { cvss: '9.8' }, { about: {} }, { title: 7 }].entries()) {
    assert.equal(await refresh(10 + at, change), false, JSON.stringify(change));
    assert.equal(elements.get('[data-trend-rows]').innerHTML, shown, JSON.stringify(change));
  }
  assert.equal(await refresh(30, { cvss: 0, about: 'Proof of concept' }), true);
  assert.match(elements.get('[data-trend-rows]').innerHTML, /<span>Second<\/span>[^]*<span class="score">0\.0<\/span>[^]*Proof of concept/);
});

test('a stalled trending feed does not block a bookmarked search', async t => {
  const { elements, calls } = startPage(t, { search: '?q=widget', trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  assert.ok(calls.includes('/CVE_list.json'));
  assert.equal(elements.get('[data-search]').value, 'widget');
  assert.match(elements.get('[data-results]').innerHTML, /href="\/CVE-2026-1234"/);
});

test('a bookmarked typo is corrected when indexing finishes without changing filters', async t => {
  const { elements, context } = startPage(t, {
    search: '?q=wdiget&src=github&kev=1&sort=newest',
    trending: new Promise(() => {}),
    kev: { 'CVE-2026-1234': ['2026-10-06', false] }
  });
  await new Promise(setImmediate);
  assert.equal(vm.runInContext('wordIndex.ready', context), true);
  assert.match(elements.get('[data-results]').innerHTML, /href="\/CVE-2026-1234"/);
  assert.equal(elements.get('[data-status]').textContent, '1 CVE for widget');
  assert.equal(elements.get('[data-search]').value, 'wdiget');
  assert.equal(vm.runInContext('state.query', context), 'wdiget');
  assert.equal(vm.runInContext('state.sort', context), 'NEWEST');
  assert.equal(vm.runInContext('state.kevOnly', context), true);
  assert.equal(vm.runInContext("[...state.filters.source].join(',')", context), 'GITHUB');
});

/** A page whose searches are answered with the word index held back or finished. */
async function answers(t, entries, options = {}) {
  const { context, elements } = startPage(t, { trending: new Promise(() => {}), ...options,
    entries: entries.map(([cve, desc]) => ({ cve, desc, poc: ['https://github.com/owner/' + cve.slice(-4)] })) });
  await until(context, 'wordIndex.ready');
  return (query, ready, sources) => {
    vm.runInContext(`wordIndex.ready = ${ready}; state.query = ${JSON.stringify(query)}; state.filters.source = new Set(${JSON.stringify(sources || [])});
      if (!state.filters.source.size) state.filters.source = new Set(FILTER_OPTIONS.source.map(([value]) => value)); render()`, context);
    const list = elements.get('[data-results]').innerHTML;
    return [elements.get('[data-status]').textContent, resultIds(list).join() || list.replace(/<[^>]+>/g, '').replaceAll('&quot;', '"')];
  };
}

test('a search that finds nothing is final only once no typo is left to correct', async t => {
  const said = await answers(t, [['CVE-2026-1000', 'apache widget'], ['CVE-2026-1001', 'nginx gadget l2390dw']]);
  const none = query => ['0 CVEs', `No CVE with a public exploit for ${query}.`];
  // Nothing that is no plain word gets corrected, above all no number: another one is another CVE.
  for (const query of ['CVE-2026-1005', 'cve20261005 -absent', '1005', 'zzz', '"wdiget"']) {
    for (const ready of [false, true]) assert.deepEqual(said(query, ready), none(query));
  }
  for (const query of ['zzzzqq', 'apache gadget']) {
    assert.deepEqual(said(query, false), ['Loading', `No exact match for ${query}.`]);
    assert.deepEqual(said(query, true), none(query));
  }
  for (const [query, word, cve] of [['wdiget', 'widget', 'CVE-2026-1000'], ['l2391dw', 'l2390dw', 'CVE-2026-1001']]) {
    assert.deepEqual(said(query, false), ['Loading', `No exact match for ${query}.`]);
    assert.deepEqual(said(query, true), [`1 CVE for ${word}`, cve]);
  }
  assert.deepEqual(said('widget', false, ['VULHUB']), ['Loading', 'No exact match for widget with these filters.']);
  assert.deepEqual(said('widget', true, ['VULHUB']), ['0 CVEs', 'No CVE for widget matches these filters.']);
});

test('a search left open is answered when the word index is finished', async t => {
  const { context, elements } = startPage(t, { search: '?q=wdiget', trending: new Promise(() => {}) });
  await until(context, 'wordIndex.ready');
  for (const [query, answer] of [['wdiget', '1 CVE for widget'], ['zzzzqq', '0 CVEs']]) {
    vm.runInContext(`state.query = '${query}'; wordIndex.ready = false; render()`, context);
    assert.equal(elements.get('[data-status]').textContent, 'Loading');
    vm.runInContext('buildWordIndex()', context);
    await until(context, 'wordIndex.ready');
    assert.equal(elements.get('[data-status]').textContent, answer);
  }
});

test('the name of a vulnerability is never taken for a typo', async t => {
  const said = await answers(t, [['CVE-2021-44228', 'Log4j'], ['CVE-2026-1000', 'log4shel'], ['CVE-2026-1001', 'constructr'],
    ['CVE-2021-34527', 'Nightmare entry point']]);
  for (const ready of [false, true]) {
    for (const [name, cve] of [['log4shell', 'CVE-2021-44228'], ['print nightmare', 'CVE-2021-34527']]) {
      assert.deepEqual(said(name, ready), ['1 CVE', cve]);
      assert.deepEqual(said(name, ready, ['VULHUB']), ['0 CVEs', `No CVE for ${name} matches these filters.`]);
    }
    for (const query of ['log4shell -absent', 'print nightmare -absent']) {
      assert.deepEqual(said(query, ready), ['0 CVEs', `No CVE with a public exploit for ${query}.`]);
    }
  }
  assert.deepEqual(said('log4shell zzzzqq', true), ['0 CVEs', 'No CVE with a public exploit for log4shell zzzzqq.']);
  // An excluded word is no part of a name.
  assert.deepEqual(said('print -nightmare', false), ['Loading', 'No exact match for print -nightmare.']);
  assert.deepEqual(said('print -nightmare', true),
    ['0 CVEs for point -nightmare', 'No CVE with a public exploit for point -nightmare.']);
  // A word every object knows is no name.
  assert.deepEqual(said('constructor', false), ['Loading', 'No exact match for constructor.']);
  assert.deepEqual(said('constructor', true), ['1 CVE for constructr', 'CVE-2026-1001']);
});

test('a file that lands while someone types does not answer for the search still to come', async t => {
  const clock = fakeClock(Date.parse('2026-10-21T12:00:00Z'));
  const { context, elements } = startPage(t, { clock, trending: new Promise(() => {}) });
  await until(context, 'wordIndex.ready');
  const input = elements.get('[data-search]'), results = elements.get('[data-results]');
  const type = text => { input.value = text; input.events.input(); };
  const lands = () => vm.runInContext('if (state.ready && searching()) renderResults()', context);
  type('wdiget');
  lands();
  assert.equal(elements.get('[data-trending]').hidden, false);
  assert.equal(elements.get('[data-status]').textContent, '');
  clock.advance(160);
  assert.equal(elements.get('[data-status]').textContent, '1 CVE for widget');
  type('zzzzqq');
  clock.advance(160);
  type('widget');
  lands();
  assert.match(results.innerHTML, /for zzzzqq/);
  clock.advance(160);
  assert.deepEqual(resultIds(results.innerHTML), ['CVE-2026-1234']);
  // The same words again after the page was home: the old answer had filters.
  vm.runInContext("state.filters.source = new Set(['VULHUB']); render()", context);
  assert.match(results.innerHTML, /for widget matches these filters/);
  vm.runInContext("ratingsLoaded = false; state.filters.severity = new Set(['CRITICAL']); render()", context);
  type('');
  elements.get('[data-clear-filters]').events.click();
  type('widget');
  lands();
  assert.equal(elements.get('[data-trending]').hidden, false);
  clock.advance(160);
  assert.deepEqual(resultIds(results.innerHTML), ['CVE-2026-1234']);
});

test('newest sorts by publication date rather than identifier allocation order', async t => {
  const entries = [
    { cve: 'CVE-2026-99999', published: '2026-01-01', poc_observed: '2026-10-23' },
    { cve: 'CVE-2025-1234', published: '2026-10-21' },
    { cve: 'CVE-2026-88888', published: '2026-10-20' },
    { cve: 'CVE-2026-99998' },
    { cve: 'CVE-2026-1234', metadata_pending: true, poc_observed: '2026-10-22' }
  ].map(row => ({ ...row, desc: 'widget', poc: ['https://github.com/owner/' + row.cve] }));
  const { elements } = startPage(t, { search: '?q=widget&sort=newest', entries, trending: new Promise(() => {}) });
  await new Promise(setImmediate);
  const ids = resultIds(elements.get('[data-results]').innerHTML);
  assert.deepEqual(ids, ['CVE-2026-1234', 'CVE-2025-1234', 'CVE-2026-88888', 'CVE-2026-99999', 'CVE-2026-99998']);
  assert.match(elements.get('[data-results]').innerHTML, /PoC observed 2026-10-22/);
});

test('unavailable homepage feeds keep the published view until a complete feed arrives', async t => {
  const feed = { items: [], landed: [], total_cves: 1, with_pocs: 0, generated: '2026-10-06T09:00:00Z' };
  for (const bad of [new Error('Feed unavailable'), {}, { ...feed, landed: null },
    { ...feed, with_pocs: -1 }, { ...feed, with_pocs: 2 },
    { ...feed, generated: 'invalid' }, { ...feed, refreshed: 'invalid' }]) {
    const { elements, context } = startPage(t, { entries: [], trending: bad instanceof Error ? Promise.reject(bad) : bad });
    await new Promise(setImmediate);
    assert.match(elements.get('[data-trend-rows]').innerHTML, /Prerendered PoC/);
    assert.equal(elements.get('[data-refreshed]').textContent, 'index built 2026-10-05 10:00 UTC');
    // The page as published is whole without it, so there is nothing to tell a reader.
    assert.equal(elements.get('[data-notices]').hidden, true);

    context.fetch = async url => {
      const file = url.split('?')[0];
      return { ok: true, json: async () => file === '/trending_poc.json' ? feed : file === '/CVE_list.json' ? [] : {} };
    };
    vm.runInContext("Date.now = () => Date.parse('2026-10-06T09:05:00Z')", context);
    assert.equal(await within(vm.runInContext('refreshData(true)', context)), true);
    assert.equal(elements.get('[data-refreshed]').textContent, 'index built 5 minutes ago');
    assert.equal(elements.get('[data-notices]').hidden, true);
    assert.match(elements.get('[data-trend-rows]').innerHTML, /No recent releases\./);
  }
});

test('an empty successful feed replaces stale homepage rows', async t => {
  const { elements } = startPage(t, { trending: { items: [], landed: [], total_cves: 1,
    with_pocs: 1, generated: '2026-10-06T09:00:00Z' } });
  await new Promise(setImmediate);
  assert.equal(elements.get('[data-trend-rows]').innerHTML, '<div class="empty">No recent releases.</div>');
});

test('an index failure stays visible when the optional trending feed arrives later', async t => {
  let finishTrending;
  const trending = new Promise(resolve => { finishTrending = resolve; });
  const { elements } = startPage(t, { search: '?q=widget', trending, indexError: true });
  await new Promise(setImmediate);
  assert.match(elements.get('[data-results]').innerHTML, /could not be loaded/);
  assert.equal(elements.get('[data-results]').hidden, false);
  finishTrending({ items: [], landed: [], total_cves: 1,
    with_pocs: 1, generated: '2026-10-06T09:00:00Z' });
  await new Promise(setImmediate);
  assert.match(elements.get('[data-results]').innerHTML, /could not be loaded/);
  assert.equal(elements.get('[data-results]').hidden, false);
  assert.equal(elements.get('[data-status]').textContent, 'Index unavailable');
});

test('late KEV data cannot hide a bookmarked search failure', async t => {
  let finishKev;
  const kev = new Promise(resolve => { finishKev = resolve; });
  const { elements } = startPage(t, {
    search: '?q=widget', trending: new Promise(() => {}), kev, indexError: true
  });
  await new Promise(setImmediate);
  finishKev({ 'CVE-2026-1234': ['2026-10-06', false] });
  await new Promise(setImmediate);
  assert.match(elements.get('[data-results]').innerHTML, /could not be loaded/);
  assert.equal(elements.get('[data-results]').hidden, false);
  assert.equal(elements.get('[data-trending]').hidden, true);
});

for (const sort of ['relevance', 'newest']) {
  test(`late EPSS data refreshes results while respecting ${sort} sort`, async t => {
    const elements = new Map();
    const document = {
      addEventListener() {},
      querySelectorAll: () => [],
      querySelector(selector) {
        if (!elements.has(selector)) {
          elements.set(selector, {
            value: '',
            innerHTML: '',
            textContent: selector === '[data-stat-pocs]' ? '2' : '',
            addEventListener() {},
            setAttribute() {},
            querySelectorAll: () => []
          });
        }
        return elements.get(selector);
      }
    };
    let finishEpss;
    const pendingEpss = new Promise(resolve => { finishEpss = resolve; });
    const records = ['CVE-2025-1234', 'CVE-2024-1234'].map(cve => ({
      cve,
      desc: 'widget remote execution',
      poc: [`https://github.com/owner/${cve}`]
    }));
    const context = vm.createContext({
      console,
      document,
      performance,
      MessageChannel,
      URLSearchParams,
      URL,
      AbortController,
      location: { pathname: '/', search: `?q=widget&sort=${sort}` },
      window: { matchMedia: () => ({ matches: false }) },
      setTimeout() {},
      clearTimeout() {},
      async fetch(url) {
        const data = url === '/epss.json' ? await pendingEpss
          : url === '/CVE_list.json' ? records
          : url === '/trending_poc.json'
            ? { items: [], landed: [], generated: '2026-10-06T09:00:00Z', total_cves: 2, with_pocs: 2 }
            : {};
        return { ok: true, json: async () => data };
      }
    });
    vm.runInContext(script, context);
    t.after(() => vm.runInContext('yieldPort.port1.close(); yieldPort.port2.close();', context));
    const listed = () => resultIds(elements.get('[data-results]').innerHTML);

    await new Promise(setImmediate);
    assert.deepEqual(listed(), ['CVE-2025-1234', 'CVE-2024-1234']);

    finishEpss({ 'CVE-2025-1234': [0.01, 0.1], 'CVE-2024-1234': [0.99, 0.999] });
    await new Promise(setImmediate);
    assert.deepEqual(listed(), sort === 'relevance'
      ? ['CVE-2024-1234', 'CVE-2025-1234']
      : ['CVE-2025-1234', 'CVE-2024-1234']);
    assert.match(elements.get('[data-results]').innerHTML, /EPSS 99%/);
  });
}

test('a mixed startup publication keeps the prerendered view and recovers from a complete build', async t => {
  const cve = 'CVE-2026-1234';
  const a = publication('2026-10-21T10:00:00Z',
    [{ cve, desc: 'old widget', poc: ['https://example.org/old'] }]);
  const b = publication('2026-10-21T11:00:00Z',
    [{ cve, desc: 'new widget', poc: ['https://example.org/new'] }]);
  const mixed = { ...a.bodies, '/CVE_list.json': b.bodies['/CVE_list.json'] };
  const clock = fakeClock(Date.parse('2026-10-21T12:00:00Z'));
  const { context, elements } = startPage(t, { search: '?q=widget', fileBodies: mixed,
    staticBuild: a.staticBuild, clock });
  await until(context, 'state.loadFailed && !refreshingData');
  assert.equal(vm.runInContext('indexMeta', context), null);
  assert.match(elements.get('[data-trend-rows]').innerHTML, /Prerendered PoC/);
  assert.equal(elements.get('[data-refreshed]').textContent, 'index built 2026-10-05 10:00 UTC');

  context.fetch = async url => byteResponse(b.bodies[url.split('?')[0]]);
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), true);
  assert.equal(vm.runInContext('dataset[0].desc', context), 'new widget');
  assert.equal(vm.runInContext('indexMeta.generated', context), b.feed.generated);
  assert.equal(elements.get('[data-notices]').hidden, true);
});

test('the final feed read rejects A/A/B and a later stable build commits', async t => {
  const cve = 'CVE-2026-1234';
  const a = publication('2026-10-21T10:00:00Z',
    [{ cve, desc: 'old widget', poc: ['https://example.org/old'] }]);
  const b = publication('2026-10-21T11:00:00Z',
    [{ cve, desc: 'new widget', poc: ['https://example.org/new'] }]);
  const changed = { ...b.feed, items: [{ cve, url: 'https://example.org/new', page: `/${cve}` }] };
  const { context } = startPage(t, { fileBodies: a.bodies, staticBuild: a.staticBuild,
    clock: fakeClock(Date.parse('2026-10-21T12:00:00Z')) });
  await until(context, 'indexMeta?.generated === "2026-10-21T10:00:00Z"');
  let feedReads = 0;
  context.fetch = async url => byteResponse(url.startsWith('/trending_poc.json')
    ? (++feedReads === 3 ? changed : b.feed) : b.bodies[url.split('?')[0]]);
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), false);
  assert.equal(feedReads, 3);
  assert.equal(vm.runInContext('indexMeta.generated', context), a.feed.generated);
  assert.equal(vm.runInContext('dataset[0].desc', context), 'old widget');

  context.fetch = async url => byteResponse(url.startsWith('/trending_poc.json')
    ? changed : b.bodies[url.split('?')[0]]);
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), true);
  assert.equal(vm.runInContext('dataset[0].desc', context), 'new widget');
  assert.equal(vm.runInContext('indexMeta.items.length', context), 1);
});

test('render failure restores the last index, footer, rows, years and word postings', async t => {
  const a = publication('2026-10-21T10:00:00Z',
    [{ cve: 'CVE-2026-1234', desc: 'old widget', poc: ['https://example.org/old'] }]);
  const b = publication('2026-10-21T11:00:00Z',
    [{ cve: 'CVE-2025-1234', desc: 'new widget', poc: ['https://example.org/new'] }]);
  b.feed.landed = [{ cve: 'CVE-2025-1234', url: 'https://example.org/new', page: '/CVE-2025-1234' }];
  const { context, elements } = startPage(t, { fileBodies: a.bodies, staticBuild: a.staticBuild,
    clock: fakeClock(Date.parse('2026-10-21T12:00:00Z')) });
  await until(context, 'indexMeta?.generated === "2026-10-21T10:00:00Z" && wordIndex.ready');
  const old = {
    footer: elements.get('[data-refreshed]').textContent,
    rows: elements.get('[data-trend-rows]').innerHTML,
    years: elements.get('[data-years]').innerHTML,
    postings: vm.runInContext('wordIndex.postings', context)
  };
  context.fetch = async url => byteResponse(url.startsWith('/trending_poc.json')
    ? b.feed : b.bodies[url.split('?')[0]]);
  vm.runInContext('globalThis.savedRenderTrending = renderTrending; renderTrending = function () { savedRenderTrending(); throw new Error("display failure"); }', context);
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), false);
  vm.runInContext('renderTrending = savedRenderTrending', context);
  assert.equal(vm.runInContext('indexMeta.generated', context), a.feed.generated);
  assert.equal(vm.runInContext('dataset[0].desc', context), 'old widget');
  assert.equal(elements.get('[data-refreshed]').textContent, old.footer);
  assert.equal(elements.get('[data-trend-rows]').innerHTML, old.rows);
  assert.equal(elements.get('[data-years]').innerHTML, old.years);
  assert.equal(vm.runInContext('wordIndex.postings', context), old.postings);
  assert.equal(vm.runInContext('wordIndex.ready', context), true);
});

test('a timed-out refresh body releases the guard for focus recovery', async t => {
  const cve = 'CVE-2026-1234';
  const a = publication('2026-10-21T10:00:00Z',
    [{ cve, desc: 'old widget', poc: ['https://example.org/old'] }]);
  const b = publication('2026-10-21T11:00:00Z',
    [{ cve, desc: 'new widget', poc: ['https://example.org/new'] }]);
  const clock = fakeClock(Date.parse('2026-10-21T12:00:00Z'));
  const { context, windowEvents } = startPage(t, { fileBodies: a.bodies,
    staticBuild: a.staticBuild, clock });
  await until(context, 'indexMeta?.generated === "2026-10-21T10:00:00Z"');
  context.fetch = async () => ({ ok: true, json: () => new Promise(() => {}) });
  const pending = vm.runInContext('refreshData(true)', context);
  await new Promise(setImmediate);
  clock.advance(30001);
  assert.equal(await within(pending), false);
  assert.equal(vm.runInContext('refreshingData', context), false);
  let reads = 0;
  context.fetch = async url => { reads++; return byteResponse(url.startsWith('/trending_poc.json')
    ? b.feed : b.bodies[url.split('?')[0]]); };
  windowEvents.get('focus')();
  await until(context, 'indexMeta?.generated === "2026-10-21T11:00:00Z"');
  const after = reads;
  windowEvents.get('focus')();
  await new Promise(setImmediate);
  assert.equal(reads, after);
});

test('optional archive digest failure retains the map and retries the same build', async t => {
  const cve = 'CVE-2026-1234';
  const a = publication('2026-10-21T10:00:00Z',
    [{ cve, desc: 'widget', poc: ['https://example.org/poc'] }],
    { '/archives.json': { 'https://example.org/poc': {
      url: 'https://web.archive.org/web/20261021100000/https://example.org/poc',
      timestamp: '20261021100000', cves: [cve] } } });
  const bodies = { ...a.bodies };
  const { context } = startPage(t, { fileBodies: bodies, staticBuild: a.staticBuild,
    clock: fakeClock(Date.parse('2026-10-21T12:00:00Z')) });
  await until(context, 'indexMeta?.generated === "2026-10-21T10:00:00Z" && archiveLoadedEpoch === 0');
  const saved = vm.runInContext('archives["https://example.org/poc"].url', context);
  const b = publication('2026-10-21T11:00:00Z', a.bodies['/CVE_list.json'],
    { '/archives.json': { 'https://example.org/poc': {
      url: 'https://web.archive.org/web/20261021110000/https://example.org/poc',
      timestamp: '20261021110000', cves: [cve] } } });
  bodies['/trending_poc.json'] = b.feed;
  bodies['/archives.json'] = a.bodies['/archives.json'];
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), true);
  await until(context, 'archivePendingEpoch === -1');
  assert.equal(vm.runInContext('archiveLoadedEpoch', context), 0);
  assert.equal(vm.runInContext('dataEpoch', context), 1);
  assert.equal(vm.runInContext('archives["https://example.org/poc"].url', context), saved);
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), false);
  await until(context, 'archivePendingEpoch === -1');
  assert.equal(vm.runInContext('archives["https://example.org/poc"].url', context), saved);
  bodies['/archives.json'] = b.bodies['/archives.json'];
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), false);
  await until(context, 'archiveLoadedEpoch === dataEpoch');
  assert.equal(vm.runInContext('archives["https://example.org/poc"].url', context),
    b.bodies['/archives.json']['https://example.org/poc'].url);
});

test('future and malformed build times cannot replace a trusted build', async t => {
  const cve = 'CVE-2026-1234';
  const a = publication('2026-10-21T10:00:00Z',
    [{ cve, desc: 'old widget', poc: ['https://example.org/old'] }]);
  const future = publication('2026-10-21T13:00:00Z',
    [{ cve, desc: 'future widget', poc: ['https://example.org/future'] }]);
  const next = publication('2026-10-21T11:00:00Z',
    [{ cve, desc: 'new widget', poc: ['https://example.org/new'] }]);
  const { context, elements } = startPage(t, { fileBodies: a.bodies, staticBuild: a.staticBuild,
    clock: fakeClock(Date.parse('2026-10-21T12:00:00Z')) });
  await until(context, 'indexMeta?.generated === "2026-10-21T10:00:00Z"');
  assert.equal(vm.runInContext('timestampMicros("2026-10-21")', context), null);
  assert.equal(vm.runInContext('timestampMicros("2026-02-30T10:00:00Z")', context), null);
  assert.equal(vm.runInContext('timestampMicros("2026-10-21T10:00:00Z") === timestampMicros("2026-10-21T12:00:00+02:00")', context), true);
  assert.equal(vm.runInContext('validBuildFeed({ generated: "2026-10-21T10:00:00Z", refreshed: "2026-10-21T10:00:00.000001Z", items: [], landed: [] })', context), false);

  context.fetch = async url => byteResponse(future.bodies[url.split('?')[0]]);
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), false);
  assert.equal(vm.runInContext('dataset[0].desc', context), 'old widget');
  vm.runInContext('paintRefreshTime({ generated: "2026-10-21T13:00:00Z" })', context);
  assert.match(elements.get('[data-refreshed]').textContent, /unknown/);
  context.fetch = async url => byteResponse(next.bodies[url.split('?')[0]]);
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), true);
  assert.equal(vm.runInContext('dataset[0].desc', context), 'new widget');
});

test('malformed idle advisory, duplicate identifiers and KEV badge mismatch cannot publish', async t => {
  const cve = 'CVE-2026-1234';
  const entries = [{ cve, desc: 'old widget', poc: ['https://example.org/old'] }];
  const a = publication('2026-10-21T10:00:00Z', entries);
  const badAdvisory = publication('2026-10-21T11:00:00Z',
    [{ cve, desc: 'new widget', poc: ['https://example.org/new'] }],
    { '/advisories.json': { [cve]: [['https://example.org/advisory', 'bad tags']] } });
  const badKev = publication('2026-10-21T11:00:00Z', badAdvisory.bodies['/CVE_list.json']);
  badKev.feed.items = [{ cve, url: 'https://example.org/new', page: `/${cve}`, kev: true }];
  const { context } = startPage(t, { search: '?q=widget', fileBodies: a.bodies,
    staticBuild: a.staticBuild, clock: fakeClock(Date.parse('2026-10-21T12:00:00Z')) });
  await until(context, 'indexMeta?.generated === "2026-10-21T10:00:00Z"');
  assert.throws(() => vm.runInContext('prepareDataset([dataset[0], dataset[0]])', context),
    /Invalid CVE entry/);
  assert.equal(vm.runInContext('validBuildFeed({ generated: "2026-10-21T11:00:00Z", items: [{ cve: "CVE-2026-1234", url: "https://example.org/poc", stars: "100" }], landed: [] })', context), false);
  assert.equal(vm.runInContext('validBuildFeed({ generated: "2026-10-21T11:00:00Z", items: [{ cve: "CVE-2026-1234", url: "https://example.org/poc", desc: {} }], landed: [] })', context), false);
  context.fetch = async url => byteResponse(badAdvisory.bodies[url.split('?')[0]]);
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), false);
  context.fetch = async url => byteResponse(url.startsWith('/trending_poc.json')
    ? badKev.feed : badKev.bodies[url.split('?')[0]]);
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), false);
  assert.equal(vm.runInContext('indexMeta.generated', context), a.feed.generated);
  assert.equal(vm.runInContext('dataset[0].desc', context), 'old widget');
  assert.deepEqual(Array.from(vm.runInContext('runSearch("widget")', context), row => row.cve), [cve]);
});

test('an initial index body timeout keeps the loading view usable and visible as failed', async t => {
  const cve = 'CVE-2026-1234';
  const a = publication('2026-10-21T10:00:00Z',
    [{ cve, desc: 'widget', poc: ['https://example.org/poc'] }]);
  const clock = fakeClock(Date.parse('2026-10-21T12:00:00Z'));
  const { context, elements } = startPage(t, { search: '?q=widget', clock, staticBuild: a.staticBuild,
    fetchImpl: url => url.startsWith('/CVE_list.json')
      ? { ok: true, arrayBuffer: () => new Promise(() => {}) }
      : byteResponse(a.bodies[url.split('?')[0]]) });
  await new Promise(setImmediate);
  assert.equal(elements.get('[data-status]').textContent, 'Loading');
  clock.advance(120001);
  await until(context, 'state.loadFailed');
  assert.match(elements.get('[data-results]').innerHTML, /could not be loaded/);
  assert.equal(vm.runInContext('indexMeta', context), null);
});

test('published path spaces remain valid while control characters and credentials are rejected', async t => {
  const { context } = startPage(t, { trending: new Promise(() => {}) });
  assert.equal(vm.runInContext('prepareDataset([{ cve: "CVE-2026-1234", poc: ["https://github.com/owner/project/blob/main/Release Notes.md"] }]).length', context), 1);
  assert.equal(vm.runInContext('validMetadata("advisories.json", { "CVE-2026-1234": [["https://example.org/Release Notes", []]] })', context), true);
  assert.equal(vm.runInContext('publicLink("https://example.org/a\\nb")', context), false);
  assert.equal(vm.runInContext('publicLink("https://user:pass@example.org/file")', context), false);
});

test('legacy cached HTML verifies a digested feed before calling it current', async t => {
  const cve = 'CVE-2026-1234';
  const a = publication('2026-10-21T10:00:00Z',
    [{ cve, desc: 'old widget', poc: ['https://example.org/old'] }]);
  const b = publication('2026-10-21T11:00:00Z',
    [{ cve, desc: 'new widget', poc: ['https://example.org/new'] }]);
  let indexReads = 0;
  const { context } = startPage(t, { search: '?q=widget',
    clock: fakeClock(Date.parse('2026-10-21T12:00:00Z')),
    fetchImpl: url => byteResponse(url.startsWith('/CVE_list.json') && indexReads++ === 0
      ? a.bodies['/CVE_list.json'] : b.bodies[url.split('?')[0]]) });
  await until(context, 'indexMeta?.generated === "2026-10-21T11:00:00Z"');
  assert.ok(indexReads >= 2);
  assert.equal(vm.runInContext('dataset[0].desc', context), 'new widget');
});

test('cold recovery restores verified search when advisory enrichment is unavailable', async t => {
  const cve = 'CVE-2026-1234';
  const a = publication('2026-10-21T10:00:00Z',
    [{ cve, desc: 'old widget', poc: ['https://example.org/old'] }]);
  const b = publication('2026-10-21T11:00:00Z',
    [{ cve, desc: 'new widget', poc: ['https://example.org/new'] }]);
  const { context, elements } = startPage(t, { search: '?q=widget', staticBuild: a.staticBuild,
    clock: fakeClock(Date.parse('2026-10-21T12:00:00Z')),
    fetchImpl: url => url.startsWith('/advisories.json') ? { ok: false, status: 503 }
      : byteResponse(b.bodies[url.split('?')[0]]) });
  await until(context, 'indexMeta?.generated === "2026-10-21T11:00:00Z"');
  assert.equal(vm.runInContext('dataset[0].desc', context), 'new widget');
  assert.match(elements.get('[data-results]').innerHTML, /href="\/CVE-2026-1234"/);
  assert.equal(notice(elements), 'Not loaded: references');
});

test('failed template ratings still apply valid canonical severity scores', async t => {
  const entries = ['LOW', 'HIGH', 'CRITICAL'].map((severity, index) => ({
    cve: `CVE-2026-123${index}`, desc: 'widget', poc: [`https://example.org/${severity}`] }));
  const scores = Object.fromEntries(entries.map((entry, index) =>
    [entry.cve, [['3.1', [3.1, 8.2, 9.8][index], ['LOW', 'HIGH', 'CRITICAL'][index]]]]));
  const a = publication('2026-10-21T10:00:00Z', entries, { '/cvss.json': scores });
  const { context, elements } = startPage(t, { search: '?q=widget&sev=critical',
    staticBuild: a.staticBuild, entries, staticTotal: 3,
    clock: fakeClock(Date.parse('2026-10-21T12:00:00Z')),
    fetchImpl: url => url.startsWith('/nuclei.json') ? { ok: false, status: 503 }
      : byteResponse(a.bodies[url.split('?')[0]]) });
  await until(context, 'state.ready && cvssLoaded && ratingsFailed');
  assert.equal(vm.runInContext('dataEpoch', context), 0);
  const html = elements.get('[data-results]').innerHTML;
  assert.match(html, /href="\/CVE-2026-1232"/);
  assert.doesNotMatch(html, /href="\/CVE-2026-1230"|href="\/CVE-2026-1231"/);
  assert.equal(notice(elements), 'Not loaded: Nuclei severities');
});

test('a hidden startup mismatch is retried when the tab becomes visible', async t => {
  const cve = 'CVE-2026-1234';
  const a = publication('2026-10-21T10:00:00Z',
    [{ cve, desc: 'old widget', poc: ['https://example.org/old'] }]);
  const b = publication('2026-10-21T11:00:00Z',
    [{ cve, desc: 'new widget', poc: ['https://example.org/new'] }]);
  const { context, document, documentEvents } = startPage(t, { search: '?q=widget',
    staticBuild: a.staticBuild, fileBodies: b.bodies,
    clock: fakeClock(Date.parse('2026-10-21T12:00:00Z')) });
  document.hidden = true;
  await until(context, 'state.loadFailed && lastDataCheck === 0');
  document.hidden = false;
  documentEvents.get('visibilitychange')();
  await until(context, 'indexMeta?.generated === "2026-10-21T11:00:00Z"');
  assert.equal(vm.runInContext('dataset[0].desc', context), 'new widget');
});

test('the search field is ready to type where a keyboard is likely, and takes the focus from nothing', t => {
  const reached = {};
  for (const [options, taken] of [[{ wide: true }, true], [{ wide: false }, false], [{ wide: true, focused: reached }, false]]) {
    const { document, elements } = startPage(t, { trending: new Promise(() => {}), ...options });
    assert.equal(document.activeElement === elements.get('[data-search]'), taken);
  }
});

test('constructor is a search term, not an inherited alias', async t => {
  const { context } = startPage(t, { search: '?q=constructor',
    entries: [{ cve: 'CVE-2026-1234', desc: 'widget', poc: ['https://example.org/poc'] }],
    trending: new Promise(() => {}) });
  await until(context, 'state.ready');
  assert.doesNotThrow(() => vm.runInContext('runSearch("constructor")', context));
  assert.equal(vm.runInContext('state.loadFailed', context), false);
});

test('a request deadline aborts its fetch and a failed refresh aborts siblings', async t => {
  const a = publication('2026-10-21T10:00:00Z',
    [{ cve: 'CVE-2026-1234', desc: 'widget', poc: ['https://example.org/old'] }]);
  const b = publication('2026-10-21T11:00:00Z', a.bodies['/CVE_list.json']);
  const clock = fakeClock(Date.parse('2026-10-21T12:00:00Z'));
  const { context } = startPage(t, { fileBodies: a.bodies, staticBuild: a.staticBuild, clock });
  await until(context, 'indexMeta?.generated === "2026-10-21T10:00:00Z"');
  let timedSignal;
  context.fetch = async (_, options) => { timedSignal = options.signal; return new Promise(() => {}); };
  const timeout = vm.runInContext('loadJSON("/stalled", {}, null, 1000)', context);
  clock.advance(1001);
  await assert.rejects(within(timeout), /timed out/);
  assert.equal(timedSignal.aborted, true);
  const siblings = [];
  context.fetch = async (url, options) => {
    if (url.startsWith('/trending_poc.json')) return byteResponse(b.feed);
    if (url.startsWith('/cvss.json')) return { ok: false, status: 503 };
    siblings.push(options.signal);
    return new Promise(() => {});
  };
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), false);
  assert.ok(siblings.length > 0);
  assert.ok(siblings.every(signal => signal.aborted));
});

test('missing row names and KEV flags use verified URL and catalogue fallbacks', async t => {
  const cve = 'CVE-2026-1234';
  const a = publication('2026-10-21T10:00:00Z',
    [{ cve, desc: 'widget', poc: ['https://example.org/old'] }]);
  const b = publication('2026-10-21T11:00:00Z',
    [{ cve, desc: 'widget', poc: ['https://example.org/new'] }],
    { '/kev.json': { [cve]: ['2026-10-21', 0] } });
  b.feed.landed = [{ cve, url: 'https://example.org/new', page: `/${cve}` }];
  const { context, elements } = startPage(t, { fileBodies: a.bodies, staticBuild: a.staticBuild,
    clock: fakeClock(Date.parse('2026-10-21T12:00:00Z')) });
  await until(context, 'indexMeta?.generated === "2026-10-21T10:00:00Z"');
  context.fetch = async url => byteResponse(url.startsWith('/trending_poc.json')
    ? b.feed : b.bodies[url.split('?')[0]]);
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), true);
  assert.match(elements.get('[data-trend-rows]').innerHTML, />example.org\/new<\/a>/);
  assert.match(elements.get('[data-trend-rows]').innerHTML, /<span class="kev">Exploited<\/span>/);
});

test('a verified feed cannot fall back to undigested file responses', async t => {
  const cve = 'CVE-2026-1234';
  const a = publication('2026-10-21T10:00:00Z',
    [{ cve, desc: 'old widget', poc: ['https://example.org/old'] }]);
  const b = publication('2026-10-21T11:00:00Z',
    [{ cve, desc: 'new widget', poc: ['https://example.org/new'] }]);
  const legacy = { ...a.feed };
  delete legacy.files;
  const { context } = startPage(t, { entries: a.bodies['/CVE_list.json'], trending: legacy,
    clock: fakeClock(Date.parse('2026-10-21T12:00:00Z')) });
  await until(context, 'indexMeta?.generated === "2026-10-21T10:00:00Z"');
  let reads = 0;
  context.fetch = async url => byteResponse(url.startsWith('/trending_poc.json')
    ? (++reads === 1 ? b.feed : legacy) : b.bodies[url.split('?')[0]]);
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), false);
  assert.equal(vm.runInContext('dataEpoch', context), 0);
  assert.equal(vm.runInContext('dataset[0].desc', context), 'old widget');
  assert.equal(vm.runInContext('requireDigests', context), true);
  const c = { ...legacy, generated: '2026-10-21T12:00:00Z' };
  context.fetch = async url => byteResponse(url.startsWith('/trending_poc.json')
    ? c : b.bodies[url.split('?')[0]]);
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), false);
  assert.equal(vm.runInContext('dataset[0].desc', context), 'old widget');
});

test('late startup failures cannot mark a newer verified snapshot unavailable', async t => {
  const a = publication('2026-10-21T10:00:00Z',
    [{ cve: 'CVE-2026-1234', desc: 'old widget', poc: ['https://example.org/old'] }]);
  const b = publication('2026-10-21T11:00:00Z',
    [{ cve: 'CVE-2026-1234', desc: 'new widget', poc: ['https://example.org/new'] }]);
  const rejectors = [];
  const { context, elements } = startPage(t, { staticBuild: a.staticBuild,
    clock: fakeClock(Date.parse('2026-10-21T12:00:00Z')),
    fetchImpl: url => ['/kev.json', '/cvss.json', '/nuclei.json'].includes(url)
      ? new Promise((_, reject) => rejectors.push(reject))
      : byteResponse(url.includes('?') ? b.bodies[url.split('?')[0]] : a.bodies[url]) });
  await until(context, 'state.ready');
  assert.equal(rejectors.length, 3);
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), true);
  rejectors.forEach(reject => reject(new Error('old request failed')));
  await new Promise(setImmediate);
  assert.equal(vm.runInContext('dataEpoch', context), 1);
  assert.equal(vm.runInContext('kevFailed || cvssFailed || ratingsFailed', context), false);
  assert.equal(vm.runInContext('missingFiles.size', context), 0);
});

test('same-build enrichment recovers KEV while advisory retry still fails', async t => {
  const cve = 'CVE-2026-1234';
  const a = publication('2026-10-21T10:00:00Z',
    [{ cve, desc: 'old widget', poc: ['https://example.org/old'] }]);
  const b = publication('2026-10-21T11:00:00Z',
    [{ cve, desc: 'new widget', poc: ['https://example.org/new'] }],
    { '/kev.json': { [cve]: ['2026-10-21', 0] },
      '/advisories.json': { [cve]: [['https://example.org/advisory', []]] } });
  let failKev = true;
  let advisoryReads = 0;
  const { context, elements } = startPage(t, { search: '?kev=1', staticBuild: a.staticBuild,
    clock: fakeClock(Date.parse('2026-10-21T12:00:00Z')),
    fetchImpl: url => {
      const file = url.split('?')[0];
      if (url.includes('?') && file === '/advisories.json') advisoryReads++;
      if (url.includes('?') && (file === '/advisories.json' || (file === '/kev.json' && failKev)))
        return { ok: false, status: 503 };
      return byteResponse(url.includes('?') ? b.bodies[file] : a.bodies[file]);
    } });
  await until(context, 'state.ready');
  vm.runInContext('indexMeta = null', context);
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), true);
  assert.equal(vm.runInContext('kevLoaded', context), false);
  assert.equal(notice(elements), 'Not loaded: exploited status, references');
  failKev = false;
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), false);
  assert.equal(vm.runInContext('kevLoaded', context), true);
  assert.ok(advisoryReads >= 2);
  assert.equal(elements.get('[data-stat-kev]').textContent, '1');
  assert.equal(notice(elements), 'Not loaded: references');
});

test('cold core failure aborts stalled optional downloads promptly', async t => {
  const a = publication('2026-10-21T10:00:00Z',
    [{ cve: 'CVE-2026-1234', desc: 'widget', poc: ['https://example.org/old'] }]);
  for (const variant of ['http', 'count', 'shape']) {
    const { context } = startPage(t, { indexError: true, trending: new Promise(() => {}),
      clock: fakeClock(Date.parse('2026-10-21T12:00:00Z')) });
    await until(context, 'state.loadFailed');
    const siblings = [];
    const body = variant === 'count' ? [] : [{}];
    const feed = variant === 'http' ? a.feed :
      { ...a.feed, files: { ...a.feed.files, 'CVE_list.json': digest(body) } };
    context.fetch = async (url, options) => {
      if (url.startsWith('/trending_poc.json')) return byteResponse(feed);
      if (url.startsWith('/CVE_list.json')) return variant === 'http'
        ? { ok: false, status: 503 } : byteResponse(body);
      siblings.push(options.signal);
      return new Promise(() => {});
    };
    assert.equal(await within(vm.runInContext('refreshData(true)', context), 500), false);
    assert.ok(siblings.length > 0);
    assert.ok(siblings.every(signal => signal.aborted));
  }
});

test('severity controls and notices reflect partial and total score outages', async t => {
  const { context, elements } = startPage(t, { trending: new Promise(() => {}) });
  const chips = [{ disabled: true, dataset: { filterValue: 'LOW' }, setAttribute() {} },
    { disabled: true, dataset: { filterValue: 'CRITICAL' }, setAttribute() {} }];
  elements.get('[data-filter-chips="severity"]').querySelectorAll = () => chips;
  vm.runInContext('cvssLoaded = true; ratingsFailed = true; syncSeverityAvailability()', context);
  assert.ok(chips.every(chip => !chip.disabled));
  assert.equal(vm.runInContext('[...missingFiles].join()', context), 'nuclei');
  vm.runInContext('cvssLoaded = false; cvssFailed = true; syncSeverityAvailability()', context);
  assert.ok(chips.every(chip => chip.disabled));
  assert.equal(vm.runInContext('[...missingFiles].sort().join()', context), 'cvss,nuclei');
});

test('failed startup KEV repaints the published count before feed recovery', async t => {
  const { elements } = startPage(t, { trending: Promise.reject(new Error('feed failed')),
    kev: Promise.reject(new Error('KEV failed')) });
  await new Promise(setImmediate);
  assert.equal(elements.get('[data-stat-kev]').textContent, '');
});

test('row fallback and links reject whitespace names and Unicode controls', async t => {
  const { context } = startPage(t, { trending: new Promise(() => {}) });
  const url = 'https://example.org/poc';
  const row = vm.runInContext('trendRow({url: "https://example.org/poc", source: "example.org", name: "  ", artifact: true}, true)', context);
  assert.match(row, />example.org\/poc<\/a>/);
  assert.doesNotMatch(row, /example.org\/?<\/a>/);
  context.badUrl = url + '\u2028next';
  assert.equal(vm.runInContext('publicLink(badUrl)', context), false);
  context.badUrl = url + '\u0085next';
  assert.equal(vm.runInContext('publicLink(badUrl)', context), false);
});

test('a recovered KEV file must agree with the accepted homepage badges', async t => {
  const cve = 'CVE-2026-1234';
  const a = publication('2026-10-21T10:00:00Z',
    [{ cve, desc: 'old widget', poc: ['https://example.org/old'] }]);
  const b = publication('2026-10-21T11:00:00Z',
    [{ cve, desc: 'new widget', poc: ['https://example.org/new'] }]);
  b.feed.landed = [{ cve, url: 'https://example.org/new', kev: true }];
  let failKev = true;
  const { context, elements } = startPage(t, { fileBodies: a.bodies, staticBuild: a.staticBuild,
    clock: fakeClock(Date.parse('2026-10-21T12:00:00Z')) });
  await until(context, 'indexMeta?.generated === "2026-10-21T10:00:00Z"');
  vm.runInContext('indexMeta = null', context);
  context.fetch = async url => url.startsWith('/kev.json') && failKev ? { ok: false, status: 503 }
    : byteResponse(url.startsWith('/trending_poc.json') ? b.feed : b.bodies[url.split('?')[0]]);
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), true);
  failKev = false;
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), false);
  assert.equal(vm.runInContext('kevLoaded', context), false);
  assert.equal(elements.get('[data-stat-kev]').textContent, '');
  assert.equal(vm.runInContext('[...missingFiles].join()', context), 'kev');
});

test('working legacy search survives an undigested partial replacement', async t => {
  const cve = 'CVE-2026-1234';
  const a = publication('2026-10-21T10:00:00Z',
    [{ cve, desc: 'old widget', poc: ['https://example.org/old'] }]);
  const b = publication('2026-10-21T11:00:00Z',
    [{ cve, desc: 'new widget', poc: ['https://example.org/new'] }]);
  const legacy = { ...b.feed };
  delete legacy.files;
  const { context } = startPage(t, { entries: a.bodies['/CVE_list.json'],
    trending: new Promise(() => {}), clock: fakeClock(Date.parse('2026-10-21T12:00:00Z')) });
  await until(context, 'state.ready');
  context.fetch = async url => url.startsWith('/advisories.json') ? { ok: false, status: 503 }
    : byteResponse(url.startsWith('/trending_poc.json') ? legacy : b.bodies[url.split('?')[0]]);
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), false);
  assert.equal(vm.runInContext('dataset[0].desc', context), 'old widget');
  assert.equal(vm.runInContext('dataEpoch', context), 0);
});

test('cold recovery retains a verified KEV file with the same digest', async t => {
  const cve = 'CVE-2026-1234';
  const catalogue = { [cve]: ['2026-10-21', false] };
  const a = publication('2026-10-21T10:00:00Z',
    [{ cve, desc: 'old widget', poc: ['https://example.org/old'] }], { '/kev.json': catalogue });
  const b = publication('2026-10-21T11:00:00Z',
    [{ cve, desc: 'new widget', poc: ['https://example.org/new'] }], { '/kev.json': catalogue });
  const { context, elements } = startPage(t, { fileBodies: a.bodies, staticBuild: a.staticBuild,
    clock: fakeClock(Date.parse('2026-10-21T12:00:00Z')) });
  await until(context, 'indexMeta?.generated === "2026-10-21T10:00:00Z" && kevLoaded');
  vm.runInContext('indexMeta = null', context);
  context.fetch = async url => url.startsWith('/kev.json') ? { ok: false, status: 503 }
    : byteResponse(url.startsWith('/trending_poc.json') ? b.feed : b.bodies[url.split('?')[0]]);
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), true);
  assert.equal(vm.runInContext('kevLoaded', context), true);
  assert.equal(elements.get('[data-stat-kev]').textContent, '1');
  assert.equal(vm.runInContext('missingFiles.size', context), 0);
});

test('a first request that lands while the feed is read again still counts', async t => {
  const entries = ['CVE-2026-1234', 'CVE-2026-1235'].map(cve => ({ cve, desc: 'widget', poc: ['https://example.org/' + cve] }));
  const a = publication('2026-10-21T10:00:00Z', entries, { '/kev.json': { 'CVE-2026-1234': ['2026-10-21', 0] } });
  for (const lands of [2, 3]) {
    let land, reads = 0;
    const { context, elements } = startPage(t, { search: '?kev=1', staticBuild: a.staticBuild,
      clock: fakeClock(Date.parse('2026-10-21T12:00:00Z')),
      fetchImpl: async url => {
        const [file, query] = url.split('?');
        if (file === '/kev.json' && !query) await new Promise(resolve => { land = resolve; });
        else if (file === '/kev.json' || (file === '/trending_poc.json' && !query)) return { ok: false, status: 503 };
        else if (file === '/trending_poc.json' && ++reads === lands) {
          land();
          await until(context, 'kevLoaded');
        }
        return byteResponse(a.bodies[file]);
      } });
    await until(context, 'dataEpoch');
    assert.deepEqual(resultIds(elements.get('[data-results]').innerHTML), ['CVE-2026-1234'], `feed read ${lands}`);
    assert.equal(elements.get('[data-notices]').hidden, true);
    assert.equal(elements.get('[data-stat-kev]').textContent, '1');
  }
});

test('legacy prerendered feed hash does not require a missing file manifest', async t => {
  const a = publication('2026-10-21T10:00:00Z',
    [{ cve: 'CVE-2026-1234', desc: 'widget', poc: ['https://example.org/poc'] }]);
  const legacy = { ...a.feed };
  delete legacy.files;
  const bodies = { ...a.bodies, '/trending_poc.json': legacy };
  const staticBuild = { ...a.staticBuild, 'data-files': '{}', 'data-feed-digest': digest(legacy) };
  const { context } = startPage(t, { fileBodies: bodies, staticBuild,
    clock: fakeClock(Date.parse('2026-10-21T12:00:00Z')) });
  await until(context, 'indexMeta?.generated === "2026-10-21T10:00:00Z"');
  assert.equal(vm.runInContext('requireDigests', context), false);
});

test('late startup feed failure does not restart a completed recovery', async t => {
  const a = publication('2026-10-21T10:00:00Z',
    [{ cve: 'CVE-2026-1234', desc: 'old widget', poc: ['https://example.org/old'] }]);
  const b = publication('2026-10-21T11:00:00Z',
    [{ cve: 'CVE-2026-1234', desc: 'new widget', poc: ['https://example.org/new'] }]);
  let rejectFeed;
  const { context } = startPage(t, { staticBuild: a.staticBuild,
    clock: fakeClock(Date.parse('2026-10-21T12:00:00Z')),
    fetchImpl: url => url === '/trending_poc.json'
      ? new Promise((_, reject) => { rejectFeed = reject; }) : byteResponse(a.bodies[url]) });
  await until(context, 'state.ready');
  let reads = 0;
  context.fetch = async url => { reads++; return byteResponse(url.startsWith('/trending_poc.json')
    ? b.feed : b.bodies[url.split('?')[0]]); };
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), true);
  const after = reads;
  rejectFeed(new Error('old feed failed'));
  await new Promise(setImmediate);
  assert.equal(reads, after);
});

test('template ratings keep severity filtering usable when CVSS fails to load', async t => {
  const entries = ['LOW', 'CRITICAL'].map((severity, index) => ({
    cve: `CVE-2026-123${index}`, desc: 'widget', poc: [`https://example.org/${severity}`] }));
  const ratings = Object.fromEntries(entries.map((entry, index) =>
    [entry.cve, { severity: ['LOW', 'CRITICAL'][index] }]));
  const a = publication('2026-10-21T10:00:00Z', entries, { '/nuclei.json': ratings });
  const { context, elements } = startPage(t, { search: '?q=widget&sev=critical', entries,
    staticTotal: 2, staticBuild: a.staticBuild,
    clock: fakeClock(Date.parse('2026-10-21T12:00:00Z')),
    fetchImpl: url => url === '/cvss.json' ? { ok: false, status: 503 }
      : byteResponse(a.bodies[url.split('?')[0]]) });
  const chips = [{ disabled: true, dataset: { filterValue: 'LOW' }, setAttribute() {} },
    { disabled: true, dataset: { filterValue: 'CRITICAL' }, setAttribute() {} }];
  elements.get('[data-filter-chips="severity"]').querySelectorAll = () => chips;
  await until(context, 'state.ready && ratingsLoaded && cvssFailed');
  assert.equal(vm.runInContext('dataEpoch', context), 0);
  assert.ok(chips.every(chip => !chip.disabled));
  assert.equal(notice(elements), 'Not loaded: CVSS');
  assert.match(elements.get('[data-results]').innerHTML, /href="\/CVE-2026-1231"/);
  assert.doesNotMatch(elements.get('[data-results]').innerHTML, /href="\/CVE-2026-1230"/);
});

test('same-build advisory recovery accepts a download longer than fifteen seconds', async t => {
  const cve = 'CVE-2026-1234';
  const a = publication('2026-10-21T10:00:00Z',
    [{ cve, desc: 'widget', poc: ['https://example.org/poc'] }],
    { '/advisories.json': { [cve]: [['https://example.org/advisory', []]] } });
  const clock = fakeClock(Date.parse('2026-10-21T12:00:00Z'));
  const { context, elements } = startPage(t, { search: '?q=widget', staticBuild: a.staticBuild,
    clock, fetchImpl: url => url === '/advisories.json' ? { ok: false, status: 503 }
      : byteResponse(a.bodies[url.split('?')[0]]) });
  await until(context, 'indexMeta && missingFiles.has("advisories")');
  context.fetch = async url => url.startsWith('/advisories.json')
    ? new Promise(resolve => clock.setTimeout(() => resolve(byteResponse(a.bodies['/advisories.json'])), 20000))
    : byteResponse(a.bodies[url.split('?')[0]]);
  const pending = vm.runInContext('refreshData(true)', context);
  await new Promise(setImmediate);
  clock.advance(20001);
  assert.equal(await within(pending), false);
  assert.equal(elements.get('[data-notices]').hidden, true);
  assert.match(elements.get('[data-results]').innerHTML, />1 reference<\/button>/);
  vm.runInContext("state.advisoryOpen.add('CVE-2026-1234'); renderResults()", context);
  assert.match(elements.get('[data-results]').innerHTML, /https:\/\/example.org\/advisory/);
});

test('failed enrichment render invalidates severity cache before another retry', async t => {
  const cve = 'CVE-2026-1234';
  const a = publication('2026-10-21T10:00:00Z',
    [{ cve, desc: 'widget', poc: ['https://example.org/poc'] }],
    { '/cvss.json': { [cve]: [['3.1', 3.1, 'LOW']] },
      '/nuclei.json': { [cve]: { severity: 'CRITICAL' } } });
  let first = true;
  const { context, elements } = startPage(t, { search: '?q=widget&sev=critical',
    staticBuild: a.staticBuild, clock: fakeClock(Date.parse('2026-10-21T12:00:00Z')),
    fetchImpl: url => ['/cvss.json', '/nuclei.json'].includes(url) ? { ok: false, status: 503 }
      : byteResponse(a.bodies[url.split('?')[0]]) });
  await until(context, 'indexMeta && cvssFailed && ratingsFailed');
  context.fetch = async url => {
    const file = url.split('?')[0];
    if (file === '/cvss.json' && !first) return { ok: false, status: 503 };
    if (file === '/nuclei.json' && first) return { ok: false, status: 503 };
    return byteResponse(a.bodies[file]);
  };
  vm.runInContext('globalThis.savedRender = render; render = function () { savedRender(); throw new Error("display failed"); }', context);
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), false);
  vm.runInContext('render = savedRender', context);
  first = false;
  assert.equal(await within(vm.runInContext('refreshData(true)', context)), false);
  assert.equal(vm.runInContext('cvssLoaded', context), false);
  assert.equal(vm.runInContext('ratingsLoaded', context), true);
  assert.equal(vm.runInContext('entrySeverity(dataset[0])', context), 'CRITICAL');
  assert.match(elements.get('[data-results]').innerHTML, /href="\/CVE-2026-1234"/);
});
