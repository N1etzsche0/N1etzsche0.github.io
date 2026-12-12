(() => {
  const aside = document.getElementById('toc-aside');
  const button = document.getElementById('toc-btn');
  const close = document.getElementById('toc-close');
  const read = document.querySelector('.read');
  const sectionLabel = button?.querySelector('.reader-section');
  if (!aside || !button) return;
  const openLabel = button.getAttribute('aria-label');
  const closeLabel = close?.getAttribute('aria-label');
  const compact = matchMedia('(max-width: 1199px)');
  const grouped = matchMedia('(max-width: 1199px), (hover: none) and (pointer: coarse)');
  const backdrop = document.createElement('div');
  backdrop.className = 'toc-backdrop';
  backdrop.hidden = true;
  backdrop.setAttribute('aria-hidden', 'true');
  document.body.append(backdrop);
  aside.tabIndex = -1;
  aside.inert = true;
  let open = false;
  let reopenOnDesktop = aside.dataset.tocAutoOpen === 'true' && compact.matches;
  let background = [];
  let branches = [];
  const english = document.documentElement.lang.toLowerCase().startsWith('en');

  function syncBranches() {
    for (const branch of branches) {
      branch.list.hidden = grouped.matches && !branch.expanded;
      branch.toggle.setAttribute('aria-expanded', String(!branch.list.hidden));
      const action = branch.list.hidden ? (english ? 'Expand' : '展开') : (english ? 'Collapse' : '收起');
      branch.toggle.setAttribute('aria-label', `${action} ${branch.title}`);
    }
  }

  function restoreBackground() {
    for (const [element, inert] of background) element.inert = inert;
    background = [];
    document.body.classList.remove('toc-open');
  }

  function syncMode() {
    restoreBackground();
    const modal = open && compact.matches;
    backdrop.hidden = !modal;
    aside.setAttribute('role', modal ? 'dialog' : 'complementary');
    if (modal) {
      aside.setAttribute('aria-modal', 'true');
      document.body.classList.add('toc-open');
      document.querySelectorAll('.navbar, .read, .site-footer, .skip-link, #toc-btn, #to-top').forEach(element => {
        background.push([element, element.inert]);
        element.inert = true;
      });
      if (!aside.contains(document.activeElement)) (close || aside).focus({ preventScroll: true });
    } else aside.removeAttribute('aria-modal');
  }

  function setOpen(value, restoreFocus = true, focusPanel = true) {
    open = value;
    if (!value) restoreBackground();
    if (value && grouped.matches && active) {
      const current = branches.find(branch => branch.item.contains(active.link));
      if (current) current.expanded = true;
    }
    syncBranches();
    aside.inert = !value;
    aside.classList.toggle('is-open', value);
    read?.classList.toggle('is-toc-open', value);
    button.setAttribute('aria-expanded', String(value));
    button.setAttribute('aria-label', value && closeLabel ? closeLabel : openLabel);
    aside.setAttribute('aria-hidden', String(!value));
    syncMode();
    schedule();
    if (value && focusPanel) (compact.matches ? (close || aside) : (active?.link || aside.querySelector('.toc a') || aside)).focus({ preventScroll: true });
    else if (restoreFocus) button.focus({ preventScroll: true });
  }
  function setManualOpen(value, restoreFocus = true) {
    reopenOnDesktop = false;
    setOpen(value, restoreFocus);
  }
  button.addEventListener('click', () => setManualOpen(!open));
  close?.addEventListener('click', () => setManualOpen(false));
  backdrop.addEventListener('click', () => setManualOpen(false));
  compact.addEventListener('change', () => {
    syncBranches();
    if (aside.dataset.tocAutoOpen === 'true' && compact.matches && open) {
      reopenOnDesktop = true;
      setOpen(false, false);
    } else if (!compact.matches && reopenOnDesktop && !open) {
      reopenOnDesktop = false;
      setOpen(true, false, false);
    } else syncMode();
  });
  grouped.addEventListener('change', () => { syncBranches(); schedule(); });
  document.getElementById('search-btn')?.addEventListener('click', () => { if (open) setManualOpen(false, false); });
  document.addEventListener('keydown', event => {
    if (open && !document.querySelector('dialog[open]') && (event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') setManualOpen(false);
  }, true);
  document.addEventListener('keydown', event => {
    if (!open || document.querySelector('.search-overlay.is-visible, dialog[open]')) return;
    if (event.key === 'Escape') { event.preventDefault(); setManualOpen(false); }
    if (event.key !== 'Tab' || !compact.matches) return;
    const controls = [...aside.querySelectorAll('a[href], button:not([disabled])')].filter(element => element.getClientRects().length);
    const first = controls[0] || aside;
    const last = controls.at(-1) || aside;
    if (event.shiftKey && (document.activeElement === first || document.activeElement === aside)) {
      event.preventDefault(); last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault(); first.focus();
    }
  });
  document.addEventListener('focusin', event => {
    if (open && compact.matches && !aside.contains(event.target) && !document.querySelector('.search-overlay.is-visible')) (close || aside).focus();
  });
  aside.addEventListener('click', event => {
    const link = event.target.closest('a[href^="#"]');
    if (!link || !compact.matches) return;
    const target = document.getElementById(decodeURIComponent(link.hash.slice(1)));
    if (!target) return;
    event.preventDefault();
    setManualOpen(false, false);
    history.pushState(null, '', link.hash);
    target.tabIndex = -1;
    target.focus({ preventScroll: true });
    target.scrollIntoView({ block: 'start', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'instant' : 'smooth' });
  });

  let sections = [];
  let active = null;
  let pending = false;
  function reveal(section) {
    if (!open || !section || aside.querySelector('.toc :focus-visible')) return;
    if (grouped.matches && !compact.matches) {
      const current = branches.find(branch => branch.list.contains(section.link));
      if (current && !current.expanded) { current.expanded = true; syncBranches(); }
    }
    const list = aside.querySelector('.toc');
    const item = section.link.getBoundingClientRect();
    const bounds = list.getBoundingClientRect();
    if (item.top < bounds.top || item.bottom > bounds.bottom) list.scrollTop += item.top - bounds.top - 12;
  }
  function enhance() {
    aside.querySelectorAll('.toc-branch-toggle').forEach(toggle => toggle.remove());
    branches = [...aside.querySelectorAll('.toc nav > ul > li')].flatMap((item, index) => {
      const list = item.querySelector(':scope > ul');
      const link = item.querySelector(':scope > a');
      if (!list || !link) return [];
      const toggle = document.createElement('button');
      toggle.type = 'button';
      toggle.className = 'toc-branch-toggle';
      toggle.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>';
      list.id = `toc-branch-${index + 1}`;
      toggle.setAttribute('aria-controls', list.id);
      item.insertBefore(toggle, list);
      const branch = { item, list, toggle, title: link.textContent.trim(), expanded: index === 0 };
      toggle.addEventListener('click', () => { branch.expanded = !branch.expanded; syncBranches(); });
      return [branch];
    });
    syncBranches();
    sections = [...aside.querySelectorAll('.toc a[href^="#"]')].map(link => ({
      link,
      heading: document.getElementById(decodeURIComponent(link.hash.slice(1)))
    })).filter(item => item.heading);
    active = null;
    schedule();
  }
  function schedule() {
    if (pending) return;
    pending = true;
    requestAnimationFrame(() => {
      pending = false;
      let current = sections[0] || null;
      const sectionTop = compact.matches ? 134 : 116;
      for (const section of sections) {
        if (section.heading.getBoundingClientRect().top <= sectionTop) current = section;
        else break;
      }
      if (current === active) { reveal(current); return; }
      for (const section of sections) {
        const selected = section === current;
        section.link.parentElement.classList.toggle('active-class', selected);
        if (selected) section.link.setAttribute('aria-current', 'location');
        else section.link.removeAttribute('aria-current');
      }
      active = current;
      if (sectionLabel) sectionLabel.textContent = current?.link.textContent.trim() || '';
      reveal(current);
    });
  }
  addEventListener('scroll', schedule, { passive: true });
  addEventListener('resize', schedule);
  document.addEventListener('flavor:enhance', enhance);
  enhance();
  if (aside.dataset.tocAutoOpen === 'true' && !compact.matches) setOpen(true, false, false);
})();
