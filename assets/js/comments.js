(() => {
  const section = document.getElementById('comments');
  if (!section) return;

  const origin = 'https://giscus.app';
  const language = document.querySelector('.language-switch');
  if (language && section.dataset.term && new URL(language.href).pathname.endsWith(section.dataset.term)) {
    const target = new URL(language.href);
    language.addEventListener('click', () => {
      const bounds = section.getBoundingClientRect();
      target.hash = bounds.top < innerHeight && bounds.bottom > 70 ? 'comments' : '';
      language.href = target.href;
    });
  }
  const currentTheme = () => document.documentElement.dataset.theme === 'dark' ? 'dark_dimmed' : 'light';
  const syncTheme = () => {
    const frame = section.querySelector('iframe.giscus-frame');
    if (frame) frame.title = section.dataset.lang === 'en' ? 'Comments' : '评论';
    frame?.contentWindow?.postMessage({ giscus: { setConfig: { theme: currentTheme() } } }, origin);
  };

  new MutationObserver(syncTheme).observe(document.documentElement, {
    attributes: true,
    attributeFilter: ['data-theme'],
  });

  // On narrow screens the floating directory and back-to-top buttons would
  // otherwise cover the comment editor and its sign-in button.
  if ('IntersectionObserver' in window) {
    const visibility = new IntersectionObserver(entries => {
      document.body.classList.toggle('comments-in-view', entries[0].isIntersecting);
    });
    visibility.observe(section);
  }

  let loaded = false;
  function loadComments() {
    if (loaded) return;
    loaded = true;
    const script = document.createElement('script');
    script.src = `${origin}/client.js`;
    script.async = true;
    script.crossOrigin = 'anonymous';
    Object.assign(script.dataset, {
      repo: section.dataset.repo,
      repoId: section.dataset.repoId,
      category: section.dataset.category,
      categoryId: section.dataset.categoryId,
      mapping: 'specific',
      term: section.dataset.term,
      strict: '1',
      reactionsEnabled: '1',
      emitMetadata: '0',
      inputPosition: 'top',
      theme: currentTheme(),
      lang: section.dataset.lang,
      loading: 'lazy',
    });
    script.addEventListener('load', () => {
      const frame = section.querySelector('iframe.giscus-frame');
      frame?.addEventListener('load', syncTheme);
      syncTheme();
    });
    script.addEventListener('error', () => {
      section.querySelector('.comments__error').hidden = false;
    });
    section.appendChild(script);
  }

  // Complete the GitHub sign-in callback immediately, even if the reader is
  // no longer scrolled to the comments after the redirect.
  if (new URLSearchParams(location.search).has('giscus') || !('IntersectionObserver' in window)) {
    loadComments();
    return;
  }
  const observer = new IntersectionObserver(entries => {
    if (entries.some(entry => entry.isIntersecting)) {
      observer.disconnect();
      loadComments();
    }
  }, { rootMargin: '500px 0px' });
  observer.observe(section);
})();
