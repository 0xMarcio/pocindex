'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const script = fs.readFileSync(path.join(__dirname, '../docs/page.js'), 'utf8');
const css = fs.readFileSync(path.join(__dirname, '../docs/style.css'), 'utf8');
const early = /THEME = \('<script>(.*?)'\s*'(.*?)<\/script>'\)/s
  .exec(fs.readFileSync(path.join(__dirname, '../scripts/build_pages.py'), 'utf8')).slice(1).join('');

/** What a stand-in knows. Asked for anything else, it says so. */
const only = known => asked => Object.hasOwn(known, asked) ? known[asked] : assert.fail(`Nothing stands in for ${asked}`);

/** A page with its switch, for a system that prefers dark or light. */
function visit({ dark = false, stored = {}, storage = 'open', hover = true, reduced = false, fades = false, rules = false, saveData = false, offline = 0 } = {}) {
  const events = { document: {}, window: {}, system: {}, button: {} };
  const listen = kind => (name, handler) => { events[kind][name] = handler; };
  const root = { dataset: {} };
  const attributes = {};
  const button = { addEventListener: listen('button'), setAttribute: (name, value) => { attributes[name] = value; }, getAttribute: name => attributes[name] };
  const system = { matches: dark, addEventListener: listen('system') };
  const head = [], fetched = [], timers = new Map(), transitions = [];
  const localStorage = new Proxy(stored, {
    get(target, name) {
      if (storage === 'blocked') throw new Error('SecurityError');
      return name === 'removeItem' ? key => { delete target[key]; } : target[name];
    },
    set(target, name, value) {
      if (storage !== 'open') throw new Error('QuotaExceededError');
      target[name] = value;
      return true;
    }
  });
  const document = {
    documentElement: root, addEventListener: listen('document'), querySelector: only({ '.shade': button }),
    createElement: tag => ({ tag }), head: { appendChild: each => (head.push(each), each), append: each => head.push(each) }
  };
  if (fades) document.startViewTransition = change => { transitions.push(change); change(); return { ready: Promise.reject(new Error('skipped')) }; };
  const context = vm.createContext({
    document, localStorage, window: { addEventListener: listen('window') }, location: { pathname: '/CVE-2024-6387' },
    navigator: { connection: { saveData } }, HTMLScriptElement: { supports: only({ speculationrules: rules }) }, Set,
    matchMedia: only({ '(prefers-color-scheme: dark)': system, '(hover: hover)': { matches: hover }, '(prefers-reduced-motion: reduce)': { matches: reduced } }),
    fetch: async url => { fetched.push(url); if (offline-- > 0) throw new Error('offline'); }, setTimeout: handler => { timers.set(timers.size + 1, handler); return timers.size; },
    clearTimeout: id => timers.delete(id)
  });
  vm.runInContext(early, context);
  const first = root.dataset.theme;
  vm.runInContext(script, context);
  return {
    root, stored, system, events, fetched, head, transitions, first,
    get dark() { return { true: true, false: false }[attributes['aria-pressed']]; },
    get bar() { return head.find(each => each.name === 'theme-color').content; },
    press() { events.button.click(); },
    rests() { for (const [id, handler] of [...timers]) { timers.delete(id); handler(); } }
  };
}

test('the page follows the system until a reader chooses', () => {
  for (const dark of [false, true]) {
    const page = visit({ dark });
    assert.deepEqual([page.first, page.root.dataset.theme, page.dark], [undefined, undefined, dark]);
    page.system.matches = !dark;
    page.events.system.change();
    assert.equal(page.dark, !dark);
    assert.equal(page.bar, dark ? '#fff' : '#1a1a1a');
  }
});

test('a choice is kept and stands before the page is drawn, and going back to the system forgets it', () => {
  const page = visit();
  page.press();
  assert.deepEqual([page.root.dataset.theme, page.stored.theme, page.dark, page.bar], ['dark', 'dark', true, '#1a1a1a']);
  const next = visit({ stored: page.stored });
  assert.deepEqual([next.first, next.dark], ['dark', true]);
  next.system.matches = true;
  next.events.system.change();
  next.system.matches = false;
  next.events.system.change();
  assert.equal(next.dark, true);
  next.press();
  assert.deepEqual([next.root.dataset.theme, 'theme' in next.stored, next.dark], [undefined, false, false]);
  const night = visit({ dark: true });
  night.press();
  assert.deepEqual([night.root.dataset.theme, night.stored.theme, night.dark], ['light', 'light', false]);
});

test('only light and dark count as a choice', () => {
  const page = visit({ dark: true, stored: { theme: 'auto' } });
  assert.deepEqual([page.first, page.root.dataset.theme, page.dark], [undefined, undefined, true]);
});

test('a choice the browser will not store holds for the page, also after Back', () => {
  for (const storage of ['blocked', 'full']) {
    const page = visit({ storage, stored: storage === 'full' ? { theme: 'light' } : {} });
    page.press();
    page.events.window.pageshow();
    assert.deepEqual([page.root.dataset.theme, page.dark], ['dark', true], storage);
    page.press();
    assert.equal(page.dark, false, storage);
    // Chosen or not, it follows the system from here on.
    page.system.matches = true;
    page.events.system.change();
    assert.deepEqual([page.root.dataset.theme, page.dark], [undefined, true], storage);
  }
  // What another tab manages to store is newer.
  const page = visit({ storage: 'full', stored: { theme: 'light' } });
  page.press();
  page.events.window.storage();
  assert.deepEqual([page.root.dataset.theme, page.dark], ['light', false]);
});

test('other tabs, Back and a page drawn ahead take over a choice', () => {
  for (const [kind, name] of [['window', 'storage'], ['window', 'pageshow'], ['document', 'prerenderingchange']]) {
    const page = visit();
    page.stored.theme = 'dark';
    page.events[kind][name]();
    assert.deepEqual([page.root.dataset.theme, page.dark], ['dark', true], name);
  }
});

test('the change fades where the browser can and the reader wants motion', () => {
  for (const [options, count] of [[{ fades: true }, 1], [{ fades: true, reduced: true }, 0], [{}, 0]]) {
    const page = visit(options);
    page.press();
    assert.deepEqual([page.dark, page.transitions.length], [true, count]);
  }
});

test('a page is drawn ahead when the pointer rests on its link, by touch only once pressed', () => {
  for (const [hover, eagerness] of [[true, 'moderate'], [false, 'conservative']]) {
    const page = visit({ rules: true, hover });
    const rules = JSON.parse(page.head.find(each => each.type === 'speculationrules').textContent);
    const ahead = [{ where: { href_matches: ['/CVE-*', '/1*', '/2*'] }, eagerness }];
    assert.deepEqual(rules, { prefetch: ahead, prerender: ahead });
    assert.equal(page.events.document.pointerover, undefined);
  }
  assert.equal(visit({ rules: true, saveData: true }).head.length, 1);
});

test('elsewhere a mouse at rest fetches a page once, and a passing one nothing', async () => {
  const page = visit();
  const links = css => css.match(/href\^="([^"]+)"/g).map(each => each.slice(7, -1));
  const over = (href, pointerType = 'mouse') => page.events.document.pointerover({ pointerType, target: {
    closest: selector => links(selector).some(start => href.startsWith(start)) ? { pathname: href } : null } });
  const leave = () => page.events.document.pointerout();
  for (const href of ['/CVE-2024-1001', '/CVE-2024-1002', '/CVE-2024-1003']) { over(href); leave(); }
  page.rests();
  assert.deepEqual(page.fetched, []);
  for (const href of ['/CVE-2024-1003', '/CVE-2024-1003', '/', '/#years', '/?q=x', '//example.org/CVE-1', '/CVE-2024-6387', '/2024']) {
    over(href);
    page.rests();
    leave();
  }
  over('/2025', 'touch');
  page.rests();
  assert.deepEqual(page.fetched, ['/CVE-2024-1003', '/2024']);
  assert.equal(visit({ saveData: true }).events.document.pointerover, undefined);
  // What did not arrive is asked for again.
  const lost = visit({ offline: 1 });
  const asked = [];
  for (let rest = 0; rest < 3; rest++) {
    lost.events.document.pointerover({ pointerType: 'mouse', target: { closest: () => ({ pathname: '/2024' }) } });
    lost.rests();
    await new Promise(setImmediate);
    asked.push(lost.fetched.length);
  }
  assert.deepEqual(asked, [1, 2, 2]);
});

test('dark is the same palette by choice and by the system, and never printed', () => {
  const [chosen, preferred] = ['@media screen {\n  :root[data-theme="dark"] {', '@media screen and (prefers-color-scheme: dark) {\n  :root:not([data-theme]) {']
    .map(start => { const at = css.indexOf(start); assert.ok(at > 0, start); return css.slice(at + start.length, css.indexOf('}', at)); });
  assert.equal(chosen, preferred);
  const names = text => [...text.matchAll(/--[\w-]+(?=:)/g)].map(match => match[0]);
  const light = css.slice(css.indexOf(':root {'), css.indexOf('}', css.indexOf(':root {')));
  assert.deepEqual(names(light).filter(name => name !== '--gutter'), names(chosen));
  // Chrome darkens a light page on a dark system unless it is told not to.
  assert.match(light, /color-scheme: only light;/);
  // The disc has turned before its script comes, or it would turn on every page that opens dark.
  assert.deepEqual([light, chosen].map(text => /--turn: ([\w.]+)/.exec(text)[1]), ['0turn', '.5turn']);
  assert.match(css, /\.shade \{[^}]*rotate: var\(--turn\);/);
  // The bar of a mobile browser continues the page.
  const paper = text => /--paper: (#\w+)/.exec(text)[1];
  assert.ok(script.includes(`PAPER = { light: '${paper(light)}', dark: '${paper(chosen)}' }`));
});
