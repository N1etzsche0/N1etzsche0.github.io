(() => {
  const english = document.documentElement.lang.toLowerCase().startsWith('en');
  const copyLabel = window.flavorI18n?.copyCode || (english ? 'Copy code' : '复制代码');
  const icon = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1"/></svg>';
  const blocks = new WeakMap();
  let nextId = 0;
  const resize = new ResizeObserver(entries => {
    for (const { target } of entries) {
      const horizontal = target.scrollWidth > target.clientWidth;
      const vertical = getComputedStyle(target).overflowY !== 'hidden' && target.scrollHeight > target.clientHeight;
      target.closest('.highlight')?.classList.toggle('has-horizontal-scroll', horizontal);
      if (horizontal || vertical) {
        target.tabIndex = 0;
        const directions = horizontal && vertical ? (english ? 'horizontally and vertically' : '横向和纵向') : horizontal ? (english ? 'horizontally' : '横向') : (english ? 'vertically' : '纵向');
        target.setAttribute('aria-label', english ? `Code, scroll ${directions}` : `代码，可${directions}滚动`);
      } else {
        target.removeAttribute('tabindex');
        target.removeAttribute('aria-label');
      }
    }
  });

  function enhance(root) {
    root.querySelectorAll('.article-content pre').forEach(pre => {
      if (pre.closest('.lntd') && !pre.closest('.lntd:last-child')) return;
      let block = pre.closest('.highlight');
      if (block?.querySelector('.code-toolbar')) return;
      if (!block) {
        block = document.createElement('div');
        block.className = 'highlight';
        pre.before(block);
        block.append(pre);
      }
      const code = pre.querySelector('code');
      const language = code?.dataset.lang || [...(code?.classList || [])].find(name => name.startsWith('language-'))?.slice(9) || 'text';
      const lines = (code?.textContent || pre.textContent).replace(/\n$/, '').split('\n').length;
      const body = document.createElement('div');
      body.className = 'code-body';
      while (block.firstChild) body.append(block.firstChild);
      block.append(body);
      const toolbar = document.createElement('div');
      toolbar.className = 'code-toolbar';
      toolbar.setAttribute('data-pagefind-ignore', '');
      const label = document.createElement('span');
      label.className = 'code-toolbar__language';
      label.textContent = language;
      const hint = document.createElement('span');
      hint.className = 'code-scroll-hint';
      hint.textContent = english ? 'Swipe ↔' : '左右滑动 ↔';
      hint.setAttribute('aria-hidden', 'true');
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'highlight__copy';
      button.setAttribute('aria-label', copyLabel);
      button.innerHTML = icon;
      const status = document.createElement('span');
      status.textContent = english ? 'Copy' : '复制';
      status.setAttribute('role', 'status');
      button.append(status);
      toolbar.append(label, hint, button);
      block.prepend(toolbar);
      blocks.set(button, { pre, status, timer: null });

      if (lines > 30) {
        body.id = `code-body-${++nextId}`;
        block.classList.add('is-collapsed');
        const toggle = document.createElement('button');
        toggle.type = 'button';
        toggle.className = 'code-fold';
        toggle.setAttribute('aria-controls', body.id);
        toggle.setAttribute('aria-expanded', 'false');
        toggle.setAttribute('data-pagefind-ignore', '');
        const topToggle = document.createElement('button');
        topToggle.type = 'button';
        topToggle.className = 'code-fold-top';
        topToggle.textContent = english ? 'Collapse' : '收起';
        topToggle.setAttribute('aria-controls', body.id);
        toolbar.insertBefore(topToggle, button);
        const update = expanded => {
          block.classList.toggle('is-collapsed', !expanded);
          toggle.setAttribute('aria-expanded', String(expanded));
          topToggle.setAttribute('aria-expanded', String(expanded));
          toggle.textContent = expanded ? (english ? 'Collapse code' : '收起代码') : (english ? `Show all ${lines} lines` : `展开全部 ${lines} 行`);
        };
        toggle.addEventListener('click', () => {
          const expanded = toggle.getAttribute('aria-expanded') !== 'true';
          update(expanded);
          // After collapsing, keep the control in view even for very long blocks.
          if (!expanded) toggle.scrollIntoView({ block: 'nearest' });
        });
        topToggle.addEventListener('click', () => {
          update(false);
          toggle.focus({ preventScroll: true });
        });
        update(false);
        block.append(toggle);
      }
      resize.observe(pre);
    });
  }

  document.addEventListener('click', async event => {
    const button = event.target.closest('.highlight__copy');
    const block = blocks.get(button);
    if (!block || button.disabled) return;
    clearTimeout(block.timer);
    button.classList.remove('copied');
    button.disabled = true;
    try {
      const code = block.pre.querySelector('code') || block.pre;
      await navigator.clipboard.writeText(code.textContent);
      button.classList.add('copied');
      block.status.textContent = english ? 'Copied' : '已复制';
      button.setAttribute('aria-label', english ? 'Code copied' : '代码已复制');
    } catch {
      block.status.textContent = english ? 'Copy failed' : '复制失败';
      button.setAttribute('aria-label', english ? 'Copy failed; select the code to copy it' : '复制失败，请选择代码后手动复制');
    } finally {
      button.disabled = false;
      block.timer = setTimeout(() => {
        button.classList.remove('copied');
        block.status.textContent = english ? 'Copy' : '复制';
        button.setAttribute('aria-label', copyLabel);
      }, 2500);
    }
  });
  enhance(document);
  document.addEventListener('flavor:enhance', event => enhance(event.detail || document));
})();
