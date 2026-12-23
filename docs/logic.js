'use strict';

// The homepage: its search, its two lists, and the ages on them. Rows and lists
// are written by the scripts. This file finds what a search asks for and shows it.

const MIN_QUERY = 2;
// Rows drawn at once, and rows shown before a reader asks for more.
const STEP = 10;
const PAGE = 50;
const PATIENCE = 20000;
const RECHECK = 5 * 60 * 1000;
// Pieces of the index to keep, and terms of a query to look at.
const KEEP = 400;
const TERMS = 24;

const SORTS = ['RELEVANCE', 'NEWEST', 'POCS'];
// As scripts/build_search.py numbers them.
const LEVELS = ['', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
const SOURCES = ['MSF', 'NUCLEI', 'EDB', 'VULHUB', 'COLLECTIONS', 'GITHUB', 'GHSA', 'REFERENCE'];

// A page kept from before this script belongs to another one. It is read again past the caches, once.
if (!document.querySelector('[data-rows]')) {
  const address = new URL(location.href);
  if (address.searchParams.has('fresh')) document.querySelector('[data-status]').textContent = 'Not available';
  else {
    address.searchParams.set('fresh', Date.now());
    location.replace(address);
  }
  throw new Error('This script belongs to a newer page');
}

const root = document.documentElement;
const el = Object.fromEntries(['search', 'status', 'results', 'rows', 'sort', 'more', 'home', 'clear', 'refreshed']
  .map(name => [name, document.querySelector(`[data-${name}]`)]));

const state = { query: '', sort: 'RELEVANCE', kev: false, severity: new Set(), source: new Set() };

/* ---- the index, read in pieces ----------------------------------------- */

// scripts/build_search.py writes docs/search/: packed pieces in one address
// space, cut into files. A piece is read when a search needs it, and kept.
let index = null;

/** The directory, with room for what is read by it. Two builds never share it. */
async function directory(fresh = '') {
  // Asked for the way the page's preload does, or else Safari reads it twice.
  const response = await fetch(`/search/index.json${fresh}`, { mode: 'no-cors', credentials: 'include', cache: fresh ? 'no-store' : 'default', signal: AbortSignal.timeout(PATIENCE) });
  if (!response.ok) throw new Error(`Search index (${response.status})`);
  const read = await response.json();
  return { ...read, long: new Set(read.long), kept: new Map() };
}

/** What make() gives, made once. A failure is made again when it is next asked for. */
function kept(from, key, make) {
  if (!from.kept.has(key)) {
    const making = make();
    from.kept.set(key, making);
    if (from.kept.size > KEEP) from.kept.delete(from.kept.keys().next().value);
    making.catch(() => from.kept.delete(key));
  }
  return from.kept.get(key);
}

/** Where the pieces of one kind lie: behind each other, none across the end of a file. */
function places(from, kind) {
  if (!from.kept.has(kind)) {
    let [at, sizes] = from[kind];
    from.kept.set(kind, sizes.map(size => {
      if (at % from.file + size > from.file) at += from.file - at % from.file;
      at += size;
      return [at - size, size];
    }));
  }
  return from.kept.get(kind);
}

async function bytes(from, [at, size]) {
  const url = `/search/${from.version}/${Math.floor(at / from.file)}.bin`;
  const start = at % from.file;
  const cut = async whole => (await whole).subarray(start, start + size);
  if (from.kept.has(url)) return cut(from.kept.get(url));
  // Chrome makes the ranges of one file wait for each other in its cache.
  const response = await fetch(url, { cache: 'no-store', headers: { Range: `bytes=${start}-${start + size - 1}` }, signal: AbortSignal.timeout(PATIENCE) });
  if (response.status === 200) {
    // A server without ranges sends the whole file. The first copy serves every piece in it.
    if (from.kept.has(url)) response.body?.cancel();
    return cut(kept(from, url, async () => new Uint8Array(await response.arrayBuffer())));
  }
  const part = new Uint8Array(await response.arrayBuffer());
  if (response.status !== 206 || part.length !== size || !response.headers.get('Content-Range')?.startsWith(`bytes ${start}-`)) {
    throw Object.assign(new Error(`${url} (${response.status})`), { gone: response.status === 404 });
  }
  return part;
}

async function piece(from, address, read) {
  return kept(from, address[0], async () => {
    const packed = new Blob([await bytes(from, address)]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
    return read(new Uint8Array(await new Response(packed).arrayBuffer()));
  });
}

/** The next number each time: seven bits to a byte, the low ones first. */
function numbers(bytes) {
  let at = 0;
  const next = () => {
    let value = 0;
    let shift = 0;
    let byte;
    do {
      byte = bytes[at++];
      value |= (byte & 127) << shift;
      shift += 7;
    } while (byte > 127);
    return value;
  };
  next.skip = count => bytes.subarray(at, at += count);
  return next;
}

const text = bytes => new TextDecoder().decode(bytes);

/* ---- words -------------------------------------------------------------- */

// Where a word stands in a CVE's record. LEAD and EARLY: in the first 80 and 300
// characters of the description. SEVERAL: which of its links have it is known.
const [LINK, LATE, EARLY, LEAD, NAME, TITLE, ID, SEVERAL] = [1, 2, 4, 8, 16, 32, 64, 128];
const TEXT = LATE | EARLY | LEAD;
const early = mark => mark & LEAD ? 80 : mark & EARLY ? 40 : 0;
// What a match is worth. The record's title, vendor and product say what it is
// about, the name of an exploit comes next, then the description, where a word
// in the opening counts more, and last an address.
const WORTH = Uint16Array.from({ length: 128 }, (_, mark) => mark & ID ? 600 : mark & TITLE ? 400 : mark & NAME ? 350
  : mark & TEXT ? 240 + early(mark) : mark & LINK ? 80 : 0);

/** A block of the word list: for each word the CVEs that have it, where, and in which links. */
function readBlock(bytes) {
  const next = numbers(bytes);
  const keys = text(next.skip(next())).split('\n');
  let total = 0;
  const ends = keys.map(() => total += next());
  const cves = new Uint32Array(total);
  let row = 0;
  for (const end of ends) for (let last = -1; row < end; row++) cves[row] = last += next() + 1;
  const marks = next.skip(total);
  const links = new Map();
  for (row = 0; row < total; row++) {
    if (!(marks[row] & SEVERAL)) continue;
    const some = next();
    // All of so many links, or these.
    links.set(row, some % 2 ? Array.from({ length: some >> 1 }, () => next()) : some / 2);
  }
  return { keys, ends, cves, marks, links };
}

/** The place of the first value that is not below this one. */
function position(sorted, value) {
  let low = 0;
  let high = sorted.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if (sorted[middle] < value) low = middle + 1;
    else high = middle;
  }
  return low;
}

/** Each row between two keys of a list, block by block. */
async function rowsBetween(from, list, first, last, each) {
  const start = Math.max(0, position(from.first[list], first + '\0') - 1);
  const where = places(from, list).slice(start, position(from.first[list], last));
  const blocks = await Promise.all(where.map(address => piece(from, address, readBlock)));
  blocks.forEach((block, at) => {
    const end = position(block.keys, last);
    for (let key = position(block.keys, first); key < end; key++) {
      for (let row = block.ends[key - 1] || 0; row < block.ends[key]; row++) each(block, row, block.keys[key], start + at);
    }
  });
}

const joinLinks = (a, b) => typeof a === 'number' ? a : typeof b === 'number' ? b : [...new Set([...a, ...b])];
const sharedLinks = (a, b) => typeof a === 'number' ? b : typeof b === 'number' ? a : a.filter(link => b.includes(link));

/** Every CVE with a key between these two, and where it stands. */
async function standing(from, list, first, last, accept = () => true) {
  const found = { marks: new Uint8Array(from.count), links: new Map(), exact: -1 };
  await rowsBetween(from, list, first, last, (block, row, key) => {
    if (!accept(key)) return;
    const cve = block.cves[row];
    const mark = block.marks[row];
    if (mark & SEVERAL) found.links.set(cve, found.links.has(cve) ? joinLinks(found.links.get(cve), block.links.get(row)) : block.links.get(row));
    found.marks[cve] |= mark & ~SEVERAL;
    if (mark & ID && key === `${first}~`) found.exact = cve;
  });
  return found;
}

/** CVEs with a word that begins like this. A name written with dots and dashes
 *  is also in the list without them, with a mark at its end: only counts the
 *  "plain" words, or the "joined" names. */
function begins(from, beginning, only) {
  // What very many words begin with has one list of its own.
  if (from.long.has(beginning) && only !== 'joined') return standing(from, 'words', `${beginning}*`, `${beginning}*\0`);
  return standing(from, 'words', beginning, `${beginning}\x7f`, key => !only || key.endsWith('~') === (only === 'joined'));
}

/** CVEs with these words in a row, the last one as a beginning. Neighbouring
 *  pairs say so, except that "a b c" also needs them to be the same place. */
async function phrase(from, words, exact) {
  const key = words.join(' ');
  if (words.length === 1) return begins(from, key);
  if (words.length === 2 || from.phrases.includes(key)) return standing(from, 'pairs', key, `${key}\x7f`);
  const ends = words.slice(1).map((word, at) => [`${words[at]} ${word}`, at === words.length - 2 ? '\x7f' : '\0']);
  const pairs = await Promise.all(ends.map(([pair, end]) => standing(from, 'pairs', pair, pair + end)));
  const found = pairs.reduce((a, b) => {
    for (let cve = 0; cve < from.count; cve++) {
      a.marks[cve] &= b.marks[cve] & ~TEXT | (b.marks[cve] & TEXT ? TEXT : 0);
    }
    return a;
  });
  if (!exact) return found;
  const spots = await Promise.all(ends.map(([pair, end]) => standsAt(from, pair, pair + end, found.marks)));
  for (let cve = 0; cve < from.count; cve++) {
    if (found.marks[cve] && ![...spots[0].get(cve)].some(spot => spots.every((each, at) => each.get(cve).has(spot + 4 * at)))) found.marks[cve] = 0;
  }
  return found;
}

/** Where a pair stands in the records asked for: its place among a record's words * 4 + the field. */
async function standsAt(from, first, last, wanted) {
  const found = new Map();
  const rows = new Map();
  await rowsBetween(from, 'pairs', first, last, (block, row, key, at) => {
    if (!wanted[block.cves[row]]) return;
    if (!rows.has(at)) rows.set(at, new Map());
    rows.get(at).set(row, block.cves[row]);
  });
  await Promise.all([...rows].map(async ([at, some]) => {
    const next = numbers(await piece(from, places(from, 'standing')[at], bytes => bytes));
    for (let row = 0, left = some.size; left; row++) {
      const cve = some.get(row);
      if (cve !== undefined) left--;
      let place = 0;
      for (let count = next(); count; count--) {
        place += next();
        if (cve === undefined) continue;
        if (!found.has(cve)) found.set(cve, new Set());
        found.get(cve).add(place);
      }
    }
  }));
  return found;
}

const wordsOf = term => term.toLowerCase().match(/[a-z0-9]+/g) || [];
// c++, c# and .net are nothing without their signs. A short word with another
// sign beside it is that word and not the beginning of one, as in c: or v8/
const signed = term => /^(?:[a-z0-9]{1,3}(?:\+\+|#)|\.[a-z][a-z0-9]{0,2})$/i.test(term);
const alone = (term, whole) => whole.length < 4 && term.length > whole.length && wordsOf(term).length === 1 && !signed(term);

/** What a term as typed finds. */
async function lookup(from, term) {
  const raw = term.toLowerCase();
  const words = wordsOf(raw);
  if (/\s/.test(raw)) return phrase(from, words, true);
  const whole = words.join('');
  if (signed(raw)) return standing(from, 'words', raw, `${raw}\x7f`);
  if (alone(raw, whole)) return standing(from, 'words', whole, `${whole}\0`);
  if (words.length === 1) return begins(from, whole, whole.length < 4 ? 'plain' : '');
  // Dots, dashes and underscores join a name. Anything else parts words.
  if (whole.length < 4 || !/^[a-z0-9]+(?:[-_.]+[a-z0-9]+)*[-_.]*$/.test(raw)) return phrase(from, words, true);
  if (!/^\d+$/.test(whole)) return begins(from, whole);
  // A version is not the number its digits make: 1.1.29 is neither 11.2.9 nor CVE-2019-1129.
  const [found, row] = await Promise.all([begins(from, whole, 'joined'), phrase(from, words, false)]);
  const id = /^\d{4}-\d+$/.test(raw);
  for (let cve = 0; cve < from.count; cve++) {
    if (!id) found.marks[cve] &= ~ID;
    if (!row.marks[cve] && !(found.marks[cve] & ID)) found.marks[cve] = 0;
  }
  return found;
}

/* ---- a search ----------------------------------------------------------- */

/** Two words one letter apart: one too many, one missing, one other, or two swapped. */
function withinOneEdit(a, b) {
  if (Math.abs(a.length - b.length) > 1) return false;
  let at = 0;
  while (at < a.length && a[at] === b[at]) at++;
  if (a.length !== b.length) return a.length > b.length ? a.slice(at + 1) === b.slice(at) : b.slice(at + 1) === a.slice(at);
  return a.slice(at + 1) === b.slice(at + 1) || (a[at] === b[at + 1] && a[at + 1] === b[at] && a.slice(at + 2) === b.slice(at + 2));
}

/** What a query asks for: terms, each as typed, and which of them it excludes or quotes. */
function parse(query) {
  // A pasted CVE id also arrives without dashes or with spaces.
  const parts = query.replace(/^cve[\s_-]*(\d{4})[\s_-]*(\d{4,})$/i, 'CVE-$1-$2').match(/-?"[^"]+"|-?\S+/g) || [];
  return parts.slice(0, TERMS).map(part => {
    // Nearly every exploit is on GitHub, so its address says nothing.
    const [, minus, term] = /^(-?)"?(?:https?:\/\/(?:www\.)?(?:github\.com\/)?(?=\w))?(.*?)"?$/is.exec(part);
    return { part, term, excluded: !!minus, quoted: part.includes('"'), words: wordsOf(term) };
  }).filter(each => each.words.length);
}

/** Words one letter away from this one, the most used first. A known name is no
 *  typo, and neither is a number: another one is another CVE. A word that is in
 *  use gives way only to those that are far more common. */
async function alike(from, term) {
  const word = term.toLowerCase();
  if (!/^(?!cve\d+$)(?=\d*[a-z])[a-z0-9]{4,}$/.test(word) || Object.hasOwn(from.aliases, word) ||
      Object.hasOwn(from.named, word) || !from.typos[word[0]]) return [];
  const known = await piece(from, from.typos[word[0]], bytes => text(bytes).split('\n'));
  const at = known.indexOf(word);
  return known.slice(0, at < 0 ? known.length : at / 10).filter(other => withinOneEdit(word, other));
}

/** A query that finds nothing, with its typos put right: term after term gives way
 *  to the word like it that most CVEs have together with the other terms. Empty
 *  where none does. */
async function respelled(from, asked, groups) {
  const terms = asked.filter(each => !each.excluded);
  const parts = new Map(asked.map(each => [each, each.part]));
  const having = groups.map(each => each.worth);
  const options = await Promise.all(terms.map(async ({ term, quoted }) => {
    const words = quoted ? [] : (await alike(from, term)).slice(0, terms.length > 1 ? 4 : 1);
    return Promise.all(words.map(async word => ({ word, ...await standing(from, 'words', word, `${word}\0`) })));
  }));
  options.forEach((words, at) => {
    const others = having.filter((some, other) => other !== at && some.some(Boolean));
    let most = 0;
    for (const { word, marks } of words) {
      const count = marks.filter((mark, cve) => mark && others.every(some => some[cve])).length;
      if (count <= most) continue;
      most = count;
      having[at] = marks;
      parts.set(terms[at], word);
    }
  });
  const better = [...parts.values()].join(' ');
  return better === asked.map(each => each.part).join(' ') ? '' : better;
}

/** What the filters let through, as a test. */
async function filter(from, { kev, severity, source }) {
  const read = kind => piece(from, from.columns[kind], bytes => bytes);
  const [levels, origins] = await Promise.all([severity.size ? read('severity') : null, source.size ? read('source') : null]);
  const wanted = SOURCES.reduce((bits, value, at) => source.has(value) ? bits | 1 << at : bits, 0);
  // The known exploited lead the index, so their number says which they are.
  return cve => (!kev || cve < from.exploited) && (!levels || severity.has(LEVELS[levels[cve]])) && (!origins || (origins[cve] & wanted) > 0);
}

/** One number for each CVE, by which an order goes before it asks for the match: all low bytes, then all high ones. */
function column(from, kind) {
  return piece(from, from.columns[kind], bytes => Uint16Array.from({ length: from.count }, (_, cve) => bytes[cve] | bytes[from.count + cve] << 8));
}

/** A term with all it stands for: "rce" is also "remote code execution". */
async function group(from, { term }) {
  const word = term.toLowerCase();
  const [own, ...also] = await Promise.all([lookup(from, term),
    ...(Object.hasOwn(from.aliases, word) ? from.aliases[word].map(each => phrase(from, wordsOf(each), true)) : [])]);
  const worth = new Uint16Array(from.count);
  for (const { marks } of [own, ...also]) {
    for (let cve = 0; cve < worth.length; cve++) if (WORTH[marks[cve]] > worth[cve]) worth[cve] = WORTH[marks[cve]];
  }
  if (own.exact >= 0) worth[own.exact] = 1000;
  return { ...own, worth };
}

// A CVE and what an order says about it, as one number, the best the highest.
const RANKS = 1 << 20;
const ranked = (value, cve) => value * RANKS + RANKS - 1 - cve;
const cveAt = (found, place) => RANKS - 1 - found.order[found.order.length - 1 - place] % RANKS;

/** The CVEs that a query and the filters leave, in the order asked for. */
async function search(from, wanted, corrected = '') {
  const asked = parse(corrected || wanted.query);
  const terms = asked.filter(each => !each.excluded);
  const words = terms.flatMap(each => each.words);
  // "proxy shell" also finds proxyshell.
  const name = terms.length > 1 && terms.length < 5 && terms.every(each => !each.quoted && /^[a-z0-9]+$/i.test(each.term)) ? words.join('') : '';
  const nothing = !asked.length && wanted.query !== '';
  const [groups, near, whole, excluded, passes, first] = await Promise.all([
    Promise.all(terms.map(each => group(from, each))),
    terms.length > 1 ? phrase(from, words, false) : null,
    name ? lookup(from, name) : null,
    Promise.all(asked.filter(each => each.excluded).map(each => lookup(from, each.term))),
    filter(from, wanted),
    wanted.sort === 'RELEVANCE' ? null : column(from, wanted.sort === 'NEWEST' ? 'day' : 'count')
  ]);
  const order = [];
  const place = (cve, score, links) => order.push(ranked(first ? first[cve] * 2 ** 18 + score : score * 1000 + links, cve));
  // A search for the name of a vulnerability starts with that CVE, whatever the records say.
  const known = !excluded.length && Object.hasOwn(from.named, words.join('')) ? from.named[words.join('')] : undefined;
  let matched = !words.length;
  for (let cve = 0; cve < from.count && !nothing; cve++) {
    let score = 0;
    let inLinks = false;
    for (let at = 0; at < groups.length; at++) {
      const value = groups[at].worth[cve];
      if (!value) {
        score = 0;
        inLinks = false;
        break;
      }
      score += value;
      if (value === 350 || value === 80) inLinks = true;
    }
    const asName = !whole ? 0 : whole.exact === cve ? 1000 : WORTH[whole.marks[cve]];
    if (asName >= 350 && asName * terms.length > score) {
      score = asName * terms.length;
      inLinks = asName === 350;
    }
    if (terms.length && !score && cve !== known) continue;
    matched = true;
    if (!passes(cve) || excluded.some(each => each.marks[cve])) continue;
    if (near && score) {
      const mark = near.marks[cve];
      score += (mark & NAME ? 400 : mark & TEXT ? 300 + early(mark) : mark & LINK ? 100 : 0) + (asName >= 350 ? 400 : 0);
    }
    // Among equal matches, several exploits that carry the name say more than one.
    let links = 0;
    if (inLinks) {
      const having = (asName >= 350 ? [whole] : groups).map(each => each.links.get(cve) ?? (each.marks[cve] & LINK ? 1 : [])).reduce(sharedLinks);
      links = Math.min(999, typeof having === 'number' ? having : having.length);
    }
    place(cve, score + (cve === known ? 100000 : 0), links);
  }
  if (!matched && !corrected) {
    const better = await respelled(from, asked, groups);
    const again = better ? await search(from, wanted, better) : null;
    if (again?.matched) return again;
  }
  return { from, matched, corrected, order: Float64Array.from(order).sort(), pattern: pattern(from, terms, name) };
}

/** What a search's terms match in a text as it is written. */
function pattern(from, terms, name) {
  // Each with its letters and digits, by which the one that takes the most goes first, and then the one that is spelled out.
  const spaced = words => [words.join('').length, 0, words.join('[^a-z0-9]+')];
  const loose = whole => [whole.length, 0, [...whole].join('[-_.]*')];
  const parts = terms.flatMap(({ term, quoted, words }) => {
    const whole = words.join('');
    const also = Object.hasOwn(from.aliases, term.toLowerCase()) ? from.aliases[term.toLowerCase()].map(each => spaced(wordsOf(each))) : [];
    if (quoted || words.length > 1 && whole.length < 4) return [spaced(words), ...also];
    if (alone(term, whole)) return [[whole.length, 0, `${whole}(?![a-z0-9])`], ...also];
    return [[whole.length, term.length, term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')], ...(whole.length > 3 ? [loose(whole)] : []), ...also];
  }).concat(name ? [loose(name)] : []).sort((a, b) => b[0] - a[0] || b[1] - a[1]);
  // The index reads \u0130 as an i, the flag does not.
  const source = parts.map(part => part[2]).join('|').replace(/i/gi, '[i\u0130]');
  return source ? new RegExp(`(^|[^a-z0-9])(?:${source})`, 'gi') : null;
}

/* ---- the rows ----------------------------------------------------------- */

const parsed = html => Object.assign(document.createElement('template'), { innerHTML: html }).content;

/** The rows of some of what was found, in its order. Several lie in one piece. */
async function rowsOf(found, start, end) {
  const { from } = found;
  const cves = Array.from({ length: Math.max(0, Math.min(end, found.order.length) - start) }, (_, at) => cveAt(found, start + at));
  const rows = await Promise.all(cves.map(async cve =>
    (await piece(from, places(from, 'rows')[Math.floor(cve / from.each)], bytes => text(bytes).split(/(?=<article )/)))[cve % from.each]));
  return [...parsed(rows.join('')).children];
}

const marks = globalThis.CSS?.highlights ? new Highlight() : null;
if (marks) CSS.highlights.set('match', marks);

/** Mark what the search matched. The marks lie over the text and change nothing in it. */
function mark(rows, pattern) {
  if (!marks || !pattern) return;
  for (const part of rows.flatMap(row => [...row.querySelectorAll('.result-id a, .result-title, .result-desc, .poc-name a')])) {
    const walk = document.createTreeWalker(part, NodeFilter.SHOW_TEXT);
    for (let node; (node = walk.nextNode());) {
      pattern.lastIndex = 0;
      for (let match; (match = pattern.exec(node.data));) {
        const end = match.index + match[0].length;
        marks.add(new StaticRange({ startContainer: node, startOffset: match.index + match[1].length, endContainer: node, endOffset: end }));
        // The end of one match can be the boundary the next one needs.
        pattern.lastIndex = Math.max(end - 1, match.index + 1);
      }
    }
  }
}

/** Offer the full description only where it is cut. */
function prune(rows) {
  const cut = rows.map(row => row.querySelector('[data-full]')).filter(Boolean)
    .map(button => [button, button.previousElementSibling])
    .map(([button, text]) => [button, text.classList.contains('is-open') || text.scrollHeight > text.clientHeight + 1]);
  for (const [button, needed] of cut) button.hidden = !needed;
}

// toLocaleString() reads its tables on first use, for a tenth of a second on a phone.
const amount = (count, unit) => `${String(count).replace(/\B(?=(?:\d{3})+$)/g, ',')} ${unit}${count === 1 ? '' : 's'}`;

// What is on the page: what was found by which search, how many rows are drawn,
// how many may be, and whether the next one gets the focus.
let view = null;
let following = null;

function dress(rows) {
  mark(rows, view.found.pattern);
  prune(rows);
  // The rest follows once the page has painted, unless another search comes first.
  clearTimeout(following);
  following = setTimeout(grow, 150);
}

function draw(found, rows, { limit = PAGE, focus = false } = {}) {
  const count = found.order.length;
  view = { found, turn, drawn: rows.length, limit, focus, growing: false };
  marks?.clear();
  delete root.dataset.waiting;
  el.home.hidden = true;
  el.results.hidden = false;
  el.sort.hidden = !count;
  report();
  if (count) el.rows.replaceChildren(...rows);
  else say(filtering() ? `No CVE${asked(' for ')} matches these filters.` : `No CVE with a public exploit${asked(' for ')}.`);
  offer();
  dress(rows);

  function asked(before) {
    return state.query.length >= MIN_QUERY ? before + (found.corrected || state.query) : '';
  }
}

/** The only account of a search that a screen reader gets, so it is written only when it changes. */
function report() {
  const { order, corrected } = view.found;
  const found = amount(order.length, 'CVE') + (corrected ? ` for ${corrected}` : '');
  if (el.status.textContent !== found) el.status.textContent = found;
}

function say(sentence) {
  el.rows.replaceChildren(Object.assign(document.createElement('p'), { className: 'empty', textContent: sentence }));
}

function offer() {
  const left = view.found.order.length - view.limit;
  el.more.hidden = left <= 0;
  el.more.textContent = `${amount(left, 'CVE')} more`;
}

/** Leave the rows that are not drawn to the button. */
function hold() {
  if (!view || view.drawn >= view.limit) return;
  view.limit = view.drawn;
  offer();
}

/** More rows did not come: those on the page stay, and whoever asked for more is told. */
function keep(place) {
  place.turn = turn;
  if (place.focus) el.status.textContent = 'Not available';
  else report();
  place.focus = false;
  hold();
}

/** Draw the next rows, and so on to the last that is to be shown. */
async function grow() {
  const mine = view;
  // Not once another search has begun, and not past what is to be shown.
  const wanted = () => mine === view && mine?.turn === turn && mine.drawn < Math.min(mine.limit, mine.found.order.length);
  if (!wanted() || mine.growing) return;
  mine.growing = true;
  try {
    const rows = await rowsOf(mine.found, mine.drawn, Math.min(mine.limit, mine.drawn + STEP));
    if (!wanted()) return;
    mine.drawn += rows.length;
    el.rows.append(...rows);
    dress(rows);
    report();
    if (mine.focus) rows[0].querySelector('a').focus({ preventScroll: true });
    mine.focus = false;
  } catch (error) {
    const again = error.gone && await renewed(mine.found.from).catch(() => false);
    if (!wanted()) return;
    // The files of an older build are gone: as many rows of the newer one take their place.
    if (again) run(false, mine);
    else keep(mine);
  } finally {
    mine.growing = false;
  }
}

/* ---- the search as it goes ---------------------------------------------- */

const filtering = () => state.kev || state.severity.size > 0 || state.source.size > 0;
/** A query long enough to run, or a filter that runs without one. */
const searching = () => state.query.length >= MIN_QUERY || filtering();

let opening = null;
/** The index, asked for once and again after a failure. */
function opened() {
  if (index) return Promise.resolve(index);
  opening ||= directory().then(read => index = read).finally(() => { opening = null; });
  return opening;
}

let renewing = null;
/** Whether there is a newer index than the one a search used: after a deployment
 *  the files of the old one are gone. The lists and counts of the page follow. */
async function renewed(from) {
  if (index !== from) return true;
  renewing ||= directory(`?fresh=${Date.now()}`).finally(() => { renewing = null; });
  const next = await renewing;
  if (index !== from) return true;
  if (next.version === from.version) return false;
  index = next;
  checked = 0;
  recheck();
  return true;
}

let turn = 0;
let waiting = null;
let failed = false;

/** Search for what is asked now, and draw as much of it as the place a reader
 *  has reached. An answer that a newer question overtook is dropped. */
async function run(unsure = false, place = undefined) {
  const mine = ++turn;
  clearTimeout(waiting);
  failed = false;
  syncURL();
  if (!searching()) {
    view = null;
    delete root.dataset.waiting;
    el.results.hidden = true;
    el.home.hidden = false;
    el.status.textContent = '';
    return;
  }
  // What is on the page stays while someone types. A filter would drop some of
  // the rows, so they are out of sight at once, and keep their room.
  if (unsure) root.dataset.waiting = '';
  waiting = setTimeout(() => { if (mine === turn) el.status.textContent = 'Loading'; }, unsure ? 0 : 200);
  const query = state.query.length < MIN_QUERY ? '' : state.query;
  const wanted = { ...state, query, severity: new Set(state.severity), source: new Set(state.source) };
  let from = null;
  try {
    from = await opened();
    const found = await search(from, wanted);
    const rows = await rowsOf(found, 0, place?.drawn || STEP);
    if (mine === turn) draw(found, rows, place);
  } catch (error) {
    const again = mine === turn && error.gone && await renewed(from).catch(() => false);
    if (mine !== turn) return;
    if (again) return run(unsure, place);
    console.warn(error.message);
    if (place) return keep(place);
    failed = true;
    view = null;
    delete root.dataset.waiting;
    el.home.hidden = true;
    el.results.hidden = false;
    el.sort.hidden = el.more.hidden = true;
    el.status.textContent = 'Not available';
    say('The search could not be loaded. Every CVE is listed by year below.');
  } finally {
    if (mine === turn) clearTimeout(waiting);
  }
}

/** Try again what failed, once there is reason to hope. */
function recover() {
  if (failed && !document.hidden) run();
}

/* ---- the address -------------------------------------------------------- */

// A search can be linked and kept. ?q= is also what the OpenSearch description names.
const SHORT = { severity: 'sev', source: 'src' };

function readURL() {
  const asked = new URLSearchParams(location.search);
  // The page has put the query into its field. What was typed since then counts.
  state.query = el.search.value.trim();
  state.kev = asked.get('kev') === '1';
  const sort = (asked.get('sort') || '').toUpperCase();
  if (SORTS.includes(sort)) state.sort = sort;
  for (const [kind, short] of Object.entries(SHORT)) {
    const values = new Set((asked.get(short) || '').toUpperCase().split(','));
    for (const chip of chips(kind)) if (values.has(chip.value)) state[kind].add(chip.value);
    if (state[kind].size === chips(kind).length) state[kind].clear();
  }
}

// Typing should not bury the way back under one entry for each letter.
let urlTimer = null;
function syncURL() {
  clearTimeout(urlTimer);
  urlTimer = setTimeout(() => {
    const asked = new URLSearchParams();
    if (state.query.length >= MIN_QUERY) asked.set('q', state.query);
    if (state.kev) asked.set('kev', '1');
    if (state.sort !== 'RELEVANCE') asked.set('sort', state.sort.toLowerCase());
    for (const [kind, short] of Object.entries(SHORT)) {
      if (state[kind].size) asked.set(short, chips(kind).map(chip => chip.value).filter(value => state[kind].has(value)).join(','));
    }
    const next = location.pathname + (asked.size ? `?${asked}` : '');
    if (next !== location.pathname + location.search) history.replaceState(null, '', next);
  }, 300);
}

/* ---- wiring ------------------------------------------------------------- */

const chips = kind => [...document.querySelectorAll(`[data-filter="${kind}"]`)];

function syncControls() {
  for (const chip of document.querySelectorAll('[data-filter]')) {
    const { filter } = chip.dataset;
    chip.disabled = false;
    chip.setAttribute('aria-pressed', String(filter === 'kev' ? state.kev : state[filter].has(chip.value)));
  }
  for (const button of el.sort.children) button.setAttribute('aria-pressed', String(button.value === state.sort));
  el.clear.hidden = !filtering();
}

function changed() {
  syncControls();
  run(true);
}

let typing = null;
el.search.addEventListener('input', () => {
  const next = el.search.value.trim();
  if (next === state.query) return;
  state.query = next;
  clearTimeout(typing);
  // Clearing the field is instant, a letter waits for the next one.
  if (next.length < MIN_QUERY) run();
  else typing = setTimeout(run, 100);
});
el.search.form.addEventListener('submit', event => event.preventDefault());

document.querySelector('.filters').addEventListener('click', event => {
  const chip = event.target.closest('button');
  if (!chip) return;
  const { filter } = chip.dataset;
  if (chip === el.clear) {
    state.kev = false;
    state.severity.clear();
    state.source.clear();
    el.search.focus({ preventScroll: true });
  } else if (filter === 'kev') state.kev = !state.kev;
  else {
    if (!state[filter].delete(chip.value)) state[filter].add(chip.value);
    // All of them is no filter.
    if (state[filter].size === chips(filter).length) state[filter].clear();
  }
  changed();
});

el.sort.addEventListener('click', event => {
  if (!event.target.value) return;
  state.sort = event.target.value;
  syncControls();
  run();
});

el.more.addEventListener('click', () => {
  view.limit += PAGE;
  view.focus = true;
  offer();
  grow();
});

el.rows.addEventListener('click', event => {
  const button = event.target.closest('button');
  if (!button) return;
  if ('full' in button.dataset) {
    const open = button.previousElementSibling.classList.toggle('is-open');
    button.textContent = open ? 'Show less' : 'Full description';
  } else if ('rest' in button.dataset) toggle(button, restOf);
  else if ('references' in button.dataset) toggle(button, referencesOf);
});

/** Show or hide what a button stands for. It is read the first time. */
async function toggle(button, read) {
  const row = button.closest('.result-row');
  const asked = turn;
  let part = row.querySelector(`#${button.getAttribute('aria-controls')}`);
  if (!part) {
    if (button.ariaBusy === 'true') return;
    button.ariaBusy = 'true';
    try {
      part = await read(button, row);
    } catch (error) {
      // The CVE's own page has all of it, also when the files of this build are gone.
      if (turn === asked) location.href = row.querySelector('.result-id a').href;
      return;
    } finally {
      button.ariaBusy = null;
    }
    part.id = `${row.querySelector('.result-id').textContent}-${read.name}`;
    part.hidden = true;
    button.setAttribute('aria-controls', part.id);
    // Whoever has gone on to another search is left alone.
    if (turn !== asked) return;
    if (part.matches('[data-exploits]')) mark([part], view.found.pattern);
  }
  part.hidden = !part.hidden;
  button.setAttribute('aria-expanded', String(!part.hidden));
  // More exploits appear above their button.
  if (!part.hidden && part.matches('[data-exploits]')) part.querySelector('a').focus({ preventScroll: true });
  if (button.dataset.less) [button.dataset.less, button.textContent] = [button.textContent, button.dataset.less];
}

async function restOf(button) {
  const part = document.createElement('div');
  part.dataset.exploits = '';
  part.append(parsed(await piece(view.found.from, button.dataset.rest.split('-').map(Number), text)));
  button.before(part);
  button.dataset.less = 'Show fewer';
  return part;
}

/** The references as the CVE's page lists them. */
async function referencesOf(button, row) {
  const response = await fetch(row.querySelector('.result-id a').href, { signal: AbortSignal.timeout(PATIENCE) });
  const page = new DOMParser().parseFromString(await response.text(), 'text/html');
  const part = document.createElement('div');
  part.append(...page.querySelector('#references').children);
  part.querySelector('h2').remove();
  button.closest('.result-meta').after(part);
  return part;
}

document.querySelector('.switch').addEventListener('click', event => {
  const { list } = event.target.dataset;
  if (!list) return;
  for (const button of event.currentTarget.children) button.setAttribute('aria-pressed', String(button === event.target));
  for (const each of el.home.querySelectorAll('[data-rows-of]')) each.hidden = each.dataset.rowsOf !== list;
});

// Typing anywhere on the page means typing into the search field. The keystroke
// is not swallowed: focusing during keydown lets the character land in the
// field it just moved to, so the first letter is never lost.
document.addEventListener('keydown', event => {
  if (event.ctrlKey || event.metaKey || event.altKey) return;
  const active = document.activeElement;
  if (active === el.search) {
    if (event.key === 'Escape') {
      el.search.value = '';
      el.search.dispatchEvent(new Event('input', { bubbles: true }));
      el.search.blur();
    }
    return;
  }
  if (active?.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT', 'BUTTON', 'SUMMARY'].includes(active?.tagName)) return;
  // A lone slash is the shortcut, so it focuses without typing itself.
  if (event.key === '/') event.preventDefault();
  else if (event.key.length !== 1 && event.key !== 'Backspace') return;
  el.search.focus();
});

// Who goes on to the years or the sources is not to see them pushed away by rows
// that are still on their way. The button has those.
document.addEventListener('click', event => { if (event.target.closest('a[href^="#"]')) hold(); });

const pruneAll = () => prune([...el.rows.querySelectorAll('.result-row')]);
window.addEventListener('resize', pruneAll);
document.fonts.ready.then(pruneAll);
window.addEventListener('online', recover);

/* ---- ages and new builds ------------------------------------------------- */

/** "3 hours ago". A source that gives days alone cannot tell the hours. */
function ago(stamp, now = Date.now()) {
  const days = stamp.length === 10;
  const age = Math.max(0, now - Date.parse(stamp));
  const [count, unit] = days ? [Math.floor(now / 864e5) - Math.floor(Date.parse(stamp) / 864e5), 'day']
    : age < 36e5 ? [Math.floor(age / 6e4), 'minute'] : age < 864e5 ? [Math.floor(age / 36e5), 'hour'] : [Math.floor(age / 864e5), 'day'];
  if (count < 1) return days ? 'today' : 'just now';
  return `${amount(count, unit)} ago`;
}

function age() {
  if (document.hidden) return;
  for (const time of document.querySelectorAll('time')) {
    const words = ago(time.dateTime);
    if (time.textContent !== words) time.textContent = words;
  }
}

let checked = Date.now();
/** A page left open takes over a newer build: its lists and counts, and the index
 *  for the next search. Both have to come from the same build. What a search has
 *  found stays as it is under the eyes of its reader. */
async function recheck() {
  if (document.hidden || Date.now() - checked < RECHECK) return;
  checked = Date.now();
  try {
    const next = await directory(`?fresh=${checked}`);
    if (next.built === el.refreshed.dataset.built) return;
    const response = await fetch(`/?fresh=${checked}`, { cache: 'no-store', signal: AbortSignal.timeout(PATIENCE) });
    const page = new DOMParser().parseFromString(await response.text(), 'text/html');
    if (page.querySelector('[data-refreshed]')?.dataset.built !== next.built) return;
    for (const part of document.querySelectorAll('[data-fresh]')) {
      const held = part.contains(document.activeElement) && document.activeElement.getAttribute('href');
      part.replaceChildren(...page.querySelector(`[data-fresh="${part.dataset.fresh}"]`).childNodes);
      if (held) [...part.querySelectorAll('a')].find(link => link.getAttribute('href') === held)?.focus({ preventScroll: true });
    }
    el.refreshed.dataset.built = next.built;
    age();
    if (next.version !== index?.version) index = next;
  } catch (error) {
    console.warn(error.message);
  }
}

for (const [target, name] of [[document, 'visibilitychange'], [window, 'focus']]) {
  target.addEventListener(name, () => { age(); recover(); recheck(); });
}
setInterval(() => { age(); recheck(); }, 60000);

readURL();
syncControls();
age();
run();
// The directory is on its way with the page, for the first letter.
if (!searching()) opened().catch(error => console.warn(error.message));
// Where a keyboard is the likely input the field is ready to type, unless the
// reader has reached something else already.
if (document.activeElement === document.body && matchMedia('(min-width: 900px)').matches) el.search.focus({ preventScroll: true });
