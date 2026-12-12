(() => {
  const overlay = document.getElementById('search-overlay');
  const input = document.getElementById('search-input');
  const results = document.getElementById('search-results');
  const button = document.getElementById('search-btn');
  const status = document.getElementById('search-status');
  const english = document.documentElement.lang.startsWith('en');
  if (!overlay || !input || !results || !button) return;

  const template = id => document.getElementById(`search-tpl-${id}`)?.innerHTML || '';
  const base = new URL(document.documentElement.dataset.baseUrl || '/', location.origin);
  let loader;
  let importAttempts = 0;
  let sequence = 0;
  let previousFocus;
  let background = [];
  const visible = () => overlay.classList.contains('is-visible');
  function showState(name) {
    status.textContent = '';
    results.setAttribute('aria-live', name === 'empty' ? 'off' : 'polite');
    results.innerHTML = template(name);
    results.scrollTop = 0;
  }

  function loadPagefind() {
    const moduleUrl = new URL('pagefind/pagefind.js', base);
    // Browsers cache failed module imports for the lifetime of the page.
    if (importAttempts) moduleUrl.searchParams.set('retry', String(importAttempts));
    loader ??= import(moduleUrl.href)
      .then(async pagefind => {
        await pagefind.options({ baseUrl: base.pathname, ranking: { metaWeights: { search_terms: 5 } } });
        await pagefind.init();
        return pagefind;
      })
      .catch(error => {
        loader = null;
        importAttempts++;
        if (visible()) showState('unavailable');
        throw error;
      });
    return loader;
  }

  function open() {
    if (visible()) return;
    previousFocus = document.activeElement === document.body ? button : document.activeElement;
    background = [...document.body.children]
      .filter(element => element !== overlay && !['SCRIPT', 'TEMPLATE'].includes(element.tagName))
      .map(element => [element, element.inert]);
    for (const [element] of background) element.inert = true;
    overlay.inert = false;
    overlay.classList.add('is-visible');
    document.body.classList.add('search-open');
    overlay.setAttribute('aria-hidden', 'false');
    button.setAttribute('aria-expanded', 'true');
    showState('empty');
    input.focus();
    // The index is fetched only when the visitor opens search.
    void loadPagefind().catch(() => {});
  }

  function close() {
    if (!visible()) return;
    sequence++;
    overlay.classList.remove('is-visible');
    document.body.classList.remove('search-open');
    button.setAttribute('aria-expanded', 'false');
    input.value = '';
    results.replaceChildren();
    status.textContent = '';
    overlay.inert = true;
    overlay.setAttribute('aria-hidden', 'true');
    for (const [element, inert] of background) element.inert = inert;
    background = [];
    previousFocus?.focus({ preventScroll: true });
  }

  button.addEventListener('click', open);
  document.getElementById('search-close')?.addEventListener('click', close);
  overlay.addEventListener('click', event => { if (event.target === overlay) close(); });
  results.addEventListener('click', event => {
    const link = event.target.closest('a');
    if (!link || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    // A same-page fragment doesn't unload the dialog.
    if (link.pathname === location.pathname && link.hash) {
      event.preventDefault();
      close();
      const heading = document.getElementById(decodeURIComponent(link.hash.slice(1)));
      if (heading) {
        heading.tabIndex = -1;
        heading.focus({ preventScroll: true });
      }
      if (location.hash === link.hash) heading?.scrollIntoView();
      else location.hash = link.hash;
    }
  });
  document.addEventListener('keydown', event => {
    if (event.isComposing || event.keyCode === 229) return;
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      visible() ? close() : open();
    }
    if (!visible()) return;
    if (event.key === 'Escape') { close(); return; }
    if (event.altKey || event.ctrlKey || event.metaKey) return;
    if (event.key === 'Enter' && event.target === input) {
      event.preventDefault();
      results.querySelector('.search-hit')?.click();
    }
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      const items = [input, ...results.querySelectorAll('a')];
      const current = items.indexOf(document.activeElement);
      if (current < 0 || items.length === 1) return;
      event.preventDefault();
      const next = items[(current + (event.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length];
      next.focus({ preventScroll: true });
      if (next !== input) next.scrollIntoView({ block: 'nearest' });
    }
    if (event.key === 'Tab') {
      const controls = [...overlay.querySelectorAll('input, button, a')];
      const first = controls[0];
      const last = controls.at(-1);
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
    }
  });

  const escape = text => {
    const element = document.createElement('span');
    element.textContent = text || '';
    return element.innerHTML;
  };

  function render(hits) {
    // Announce the count once instead of reading every excerpt and section.
    results.setAttribute('aria-live', 'off');
    results.replaceChildren();
    if (!hits.length) { showState('no-results'); return; }
    status.textContent = english ? `${hits.length} search result${hits.length === 1 ? '' : 's'}` : `找到 ${hits.length} 篇文章`;
    for (const item of hits) {
      const url = new URL(item.url, base);
      if (url.origin !== location.origin) continue;
      const link = document.createElement('a');
      link.className = 'search-hit';
      link.href = url.href;
      // Excerpts are generated by our local Pagefind build, including <mark>.
      link.innerHTML = `<div class="search-hit__title">${escape(item.meta.title || item.url)}</div>` +
        `<div class="search-hit__meta">${escape(item.meta.date)}</div>` +
        `<div class="search-hit__excerpt">${item.excerpt || ''}</div>`;
      results.append(link);
      // Pagefind supplies matching headings, so readers can open a specific challenge.
      const sections = (item.sub_results || []).filter(section => section.anchor && section.title).slice(0, 2);
      if (sections.length) {
        const list = document.createElement('div');
        list.className = 'search-hit__sections';
        for (const section of sections) {
          const target = new URL(section.url, base);
          if (target.origin !== url.origin || target.pathname !== url.pathname || !target.hash) continue;
          const sectionLink = document.createElement('a');
          sectionLink.href = target.href;
          sectionLink.textContent = `↳ ${section.title}`;
          list.append(sectionLink);
        }
        if (list.childElementCount) results.append(list);
      }
    }
  }

  input.addEventListener('input', async () => {
    const current = ++sequence;
    const query = input.value.trim();
    if (!query) { showState('empty'); return; }
    showState('loading');
    let pagefind;
    try {
      await new Promise(resolve => setTimeout(resolve, 200));
      if (current !== sequence || !visible()) return;
      pagefind = await loadPagefind();
      const search = await pagefind.search(query);
      if (!search || current !== sequence || !visible()) return;
      const hits = await Promise.all(search.results.slice(0, 30).map(result => result.data()));
      // Prefer a direct match in an article's tags or aliases over an incidental mention.
      const normalized = query.toLocaleLowerCase();
      const directMatch = item => (item.meta.search_terms || '').toLocaleLowerCase().split(/\s+/).includes(normalized) ? 1 : 0;
      hits.sort((left, right) => directMatch(right) - directMatch(left));
      if (current === sequence && visible()) render(hits.slice(0, 10));
    } catch {
      // The loader can succeed even when an index or fragment fails later.
      if (current !== sequence || !visible()) return;
      showState('unavailable');
      if (pagefind) {
        // A failed index can stay cached in Pagefind's worker. Recreate it so
        // that entering a new query can recover from a temporary outage.
        loader = pagefind.destroy().then(() => {
          loader = null;
          return loadPagefind();
        }).catch(error => {
          loader = null;
          throw error;
        });
        void loader.catch(() => {});
      }
    }
  });
})();
