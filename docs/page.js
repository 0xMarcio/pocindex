'use strict';

// Every page: the switch between light and dark, and a head start on the next page.
(() => {
  const PAPER = { light: '#fff', dark: '#1a1a1a' };
  const root = document.documentElement;
  const button = document.querySelector('.shade');
  const system = matchMedia('(prefers-color-scheme: dark)');
  const bar = document.head.appendChild(document.createElement('meta'));
  bar.name = 'theme-color';
  // What the reader chose where the browser would not store it, null for the system's.
  let unsaved;

  function chosen() {
    if (unsaved !== undefined) return unsaved;
    try {
      const stored = localStorage.theme;
      return stored === 'light' || stored === 'dark' ? stored : null;
    } catch (_) {
      return null;
    }
  }

  function show() {
    const choice = chosen();
    if (choice) root.dataset.theme = choice;
    else delete root.dataset.theme;
    const theme = choice || (system.matches ? 'dark' : 'light');
    button.setAttribute('aria-pressed', String(theme === 'dark'));
    bar.content = PAPER[theme];
  }

  function toggle() {
    const dark = button.getAttribute('aria-pressed') !== 'true';
    // Back to what the system prefers, the page follows the system again.
    const choice = dark === system.matches ? null : dark ? 'dark' : 'light';
    try {
      if (choice) localStorage.theme = choice;
      else localStorage.removeItem('theme');
      unsaved = undefined;
    } catch (_) {
      unsaved = choice;
    }
    show();
  }

  button.addEventListener('click', () => {
    if (!document.startViewTransition || matchMedia('(prefers-reduced-motion: reduce)').matches) toggle();
    // A fade cut short, as by a second click, is no error.
    else document.startViewTransition(toggle).ready.catch(() => {});
  });
  system.addEventListener('change', show);
  // Other tabs, a page kept for Back, and one drawn ahead of its visit.
  window.addEventListener('storage', () => { unsaved = undefined; show(); });
  window.addEventListener('pageshow', show);
  document.addEventListener('prerenderingchange', show);
  show();

  if (navigator.connection?.saveData) return;
  if (HTMLScriptElement.supports?.('speculationrules')) {
    const rules = document.createElement('script');
    rules.type = 'speculationrules';
    // Drawn where the browser can, or else only fetched.
    const ahead = [{ where: { href_matches: ['/CVE-*', '/1*', '/2*'] },
      eagerness: matchMedia('(hover: hover)').matches ? 'moderate' : 'conservative' }];
    rules.textContent = JSON.stringify({ prefetch: ahead, prerender: ahead });
    document.head.append(rules);
    return;
  }
  // Elsewhere the page is fetched once the mouse rests on its link.
  const fetched = new Set([location.pathname]);
  let rest = null;
  document.addEventListener('pointerout', () => clearTimeout(rest));
  document.addEventListener('pointerover', event => {
    const link = event.pointerType === 'mouse' && event.target.closest?.('a:is([href^="/CVE-"], [href^="/1"], [href^="/2"])');
    if (!link || fetched.has(link.pathname)) return;
    rest = setTimeout(() => {
      fetched.add(link.pathname);
      fetch(link.pathname, { priority: 'low' }).catch(() => fetched.delete(link.pathname));
    }, 100);
  });
})();
