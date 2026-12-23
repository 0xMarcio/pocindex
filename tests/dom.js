'use strict';

// As much of a browser as the homepage's script uses: it reads the HTML that
// build_pages.py writes, finds elements, passes events on, and has no layout.

const VOID = new Set(['meta', 'link', 'input', 'br', 'wbr']);
const NAMED = { amp: '&', lt: '<', gt: '>', quot: '"' };
const decoded = text => text.replace(/&(?:#x([0-9a-f]+)|#(\d+)|(amp|lt|gt|quot));/gi, (_, hex, decimal, name) =>
  name ? NAMED[name] : String.fromCodePoint(hex ? parseInt(hex, 16) : Number(decimal)));
const dashed = name => name.replace(/[A-Z]/g, letter => `-${letter.toLowerCase()}`);

class Text {
  constructor(data) { this.data = String(data); }
  get textContent() { return this.data; }
}

class Fragment {
  childNodes = [];
  listeners = {};
  get children() { return this.childNodes.filter(each => each instanceof Element); }
  get textContent() { return this.childNodes.map(each => each.textContent).join(''); }
  set textContent(value) { this.replaceChildren(value); }

  insert(at, nodes) {
    const moved = nodes.flatMap(node => node instanceof Element || node instanceof Text ? [node]
      : node instanceof Fragment ? [...node.childNodes] : [new Text(node)]);
    for (const node of moved) {
      node.parentNode?.childNodes.splice(node.parentNode.childNodes.indexOf(node), 1);
      node.parentNode = this;
    }
    this.childNodes.splice(at, 0, ...moved);
  }
  append(...nodes) { this.insert(this.childNodes.length, nodes); }
  replaceChildren(...nodes) {
    for (const node of this.childNodes) node.parentNode = null;
    this.childNodes = [];
    this.append(...nodes);
  }

  contains(node) { for (let at = node; at; at = at.parentNode) if (at === this) return true; return false; }
  *walk() { for (const each of this.children) { yield each; yield* each.walk(); } }
  querySelectorAll(selector) { return [...this.walk()].filter(each => each.matches(selector)); }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }

  addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); }
  dispatchEvent(event) {
    event.target ||= this;
    event.currentTarget = this;
    event.preventDefault ||= () => { event.defaultPrevented = true; };
    for (const listener of this.listeners[event.type] || []) listener(event);
    if (event.bubbles) (this.parentNode || this.window)?.dispatchEvent(event);
    return !event.defaultPrevented;
  }
}

class Element extends Fragment {
  constructor(tag, document) {
    super();
    Object.assign(this, { tagName: tag.toUpperCase(), ownerDocument: document, attributes: {}, tall: 40 });
    this.dataset = new Proxy({}, {
      get: (_, name) => this.attributes[`data-${dashed(String(name))}`],
      set: (_, name, value) => { this.attributes[`data-${dashed(name)}`] = String(value); return true; },
      has: (_, name) => `data-${dashed(name)}` in this.attributes,
      deleteProperty: (_, name) => delete this.attributes[`data-${dashed(name)}`]
    });
    this.classList = {
      contains: name => (this.attributes.class || '').split(' ').includes(name),
      toggle: name => {
        const had = this.classList.contains(name);
        this.attributes.class = (this.attributes.class || '').split(' ').filter(each => each && each !== name).concat(had ? [] : name).join(' ');
        return !had;
      }
    };
  }

  getAttribute(name) { return this.attributes[name] ?? null; }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  get id() { return this.attributes.id || ''; }
  set id(value) { this.attributes.id = value; }
  set className(value) { this.attributes.class = value; }
  get hidden() { return 'hidden' in this.attributes; }
  set hidden(value) { if (value) this.attributes.hidden = ''; else delete this.attributes.hidden; }
  get disabled() { return 'disabled' in this.attributes; }
  set disabled(value) { if (value) this.attributes.disabled = ''; else delete this.attributes.disabled; }
  get value() { return this.attributes.value ?? ''; }
  set value(value) { this.attributes.value = String(value); }
  get href() { return new URL(this.attributes.href, 'https://pocindex.io/').href; }
  get dateTime() { return this.attributes.datetime; }
  get form() { return this.closest('form'); }
  get content() { return this; }
  set innerHTML(html) { this.replaceChildren(read(html, this.ownerDocument)); }
  get previousElementSibling() { const all = this.parentNode.children; return all[all.indexOf(this) - 1] || null; }
  before(...nodes) { this.parentNode.insert(this.parentNode.childNodes.indexOf(this), nodes); }
  after(...nodes) { this.parentNode.insert(this.parentNode.childNodes.indexOf(this) + 1, nodes); }
  remove() { this.parentNode.childNodes.splice(this.parentNode.childNodes.indexOf(this), 1); this.parentNode = null; }
  focus() {
    let top = this;
    while (top.parentNode) top = top.parentNode;
    top.activeElement = this;
  }
  blur() { this.ownerDocument.activeElement = this.ownerDocument.body; }
  click() { if (!this.disabled) this.dispatchEvent({ type: 'click', bubbles: true }); }
  // Without a layout, a test says what does not fit.
  get scrollHeight() { return this.tall; }
  get clientHeight() { return 40; }

  closest(selector) { return this.matches(selector) ? this : this.parentNode?.closest?.(selector) || null; }
  matches(selector) {
    return selector.split(',').some(each => {
      const parts = each.trim().split(/\s+/);
      let at = this;
      if (!fits(at, parts.pop())) return false;
      while (parts.length) {
        do at = at.parentNode; while (at instanceof Element && !fits(at, parts.at(-1)));
        if (!(at instanceof Element)) return false;
        parts.pop();
      }
      return true;
    });
  }
}

/** Whether an element is one of tag, .class, #id, [attribute="value"] and [attribute^="start"], all of those that are given. */
function fits(element, simple) {
  const tests = simple.match(/^[\w*-]+|[.#][\w-]+|\[[^\]]+\]/g);
  if (tests.join('') !== simple) throw new Error(`The stand-in does not know ${simple}`);
  return tests.every(test => {
    if (test[0] === '.') return element.classList.contains(test.slice(1));
    if (test[0] === '#') return element.id === test.slice(1);
    if (test[0] !== '[') return element.tagName === test.toUpperCase();
    const [, name, start, value] = /^\[([\w-]+)(?:(\^?)="([^"]*)")?\]$/.exec(test);
    const own = element.attributes[name];
    return own !== undefined && (value === undefined || (start ? own.startsWith(value) : own === value));
  });
}

function read(html, document) {
  const top = new Fragment();
  let at = top;
  for (const [, comment, close, tag, rest, text] of html.matchAll(/(<!--.*?-->|<!DOCTYPE[^>]*>)|<\/([\w-]+)>|<([\w-]+)((?:\s+[^\s"'=<>/]+(?:="[^"]*")?)*)\s*\/?>|([^<]+)/gis)) {
    if (comment) continue;
    if (text) at.append(new Text(decoded(text)));
    else if (close) {
      if (at.tagName !== close.toUpperCase()) throw new Error(`</${close}> does not close <${at.tagName}>`);
      at = at.parentNode;
    } else {
      const element = new Element(tag, document);
      for (const [, name, value = ''] of rest.matchAll(/([^\s"'=<>/]+)(?:="([^"]*)")?/g)) element.attributes[name] = decoded(value);
      at.append(element);
      if (!VOID.has(tag)) at = element;
    }
  }
  if (at !== top) throw new Error(`<${at.tagName}> is not closed`);
  return top;
}

/** A document from its HTML. Its scripts are left out: a test runs them. */
function documentOf(html) {
  const document = new Fragment();
  document.append(read(html.replace(/<script\b.*?<\/script>/gs, ''), document));
  return Object.assign(document, {
    documentElement: document.querySelector('html'), body: document.querySelector('body'), hidden: false,
    activeElement: document.querySelector('body'), fonts: { ready: Promise.resolve() },
    createElement: tag => new Element(tag, document),
    createTreeWalker(node) {
      const texts = [];
      (function collect(each) { for (const child of each.childNodes) if (child instanceof Text) texts.push(child); else collect(child); })(node);
      return { nextNode: () => texts.shift() || null };
    }
  });
}

module.exports = { documentOf };
