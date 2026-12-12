(() => {
  const english = document.documentElement.lang.toLowerCase().startsWith('en');
  const text = english ? {
    gallery: 'Swipe to browse · pinch to zoom',
    previous: 'Previous image', next: 'Next image',
    viewer: 'Image viewer', image: 'Image', open: 'Open image', close: 'Close image viewer',
    smaller: 'Zoom out', larger: 'Zoom in', fit: 'Fit', reset: 'Fit image to screen', original: 'Open original image',
    viewport: 'Scroll or drag to explore the image', loading: 'Loading image…', error: 'Image could not be loaded.',
    touch: 'Pinch to zoom · drag to explore', mouse: 'Double-click or use + / − to zoom · drag to explore'
  } : {
    gallery: '左右滑动翻页 · 双指缩放',
    previous: '上一张图片', next: '下一张图片',
    viewer: '图片查看器', image: '图片', open: '查看大图', close: '关闭图片查看器',
    smaller: '缩小图片', larger: '放大图片', fit: '适屏', reset: '图片适应屏幕', original: '查看原图',
    viewport: '图片，可滚动或拖动查看', loading: '图片加载中…', error: '图片加载失败。',
    touch: '双指缩放 · 拖动查看', mouse: '双击或使用 + / − 缩放 · 拖动查看'
  };
  const dialog = document.createElement('dialog');
  dialog.className = 'image-lightbox';
  dialog.setAttribute('aria-label', text.viewer);
  dialog.innerHTML = `
    <div class="image-lightbox__toolbar">
      <span class="image-lightbox__title">${text.image}</span>
      <div class="image-lightbox__controls">
        <button type="button" class="image-lightbox__smaller" aria-label="${text.smaller}"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M5 12h14"/></svg></button>
        <button type="button" class="image-lightbox__reset" aria-label="${text.reset}">${text.fit}</button>
        <button type="button" class="image-lightbox__larger" aria-label="${text.larger}"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg></button>
        <a class="image-lightbox__original" target="_blank" rel="noopener noreferrer" aria-label="${text.original}" title="${text.original}"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M13 5h6v6M19 5l-9 9"/><path d="M19 13v5a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1h5"/></svg></a>
        <button type="button" class="image-lightbox__close" aria-label="${text.close}"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="m6 6 12 12M18 6 6 18"/></svg></button>
      </div>
    </div>
    <div class="image-lightbox__viewport" tabindex="0" aria-label="${text.viewport}"><div class="image-lightbox__canvas"><img class="image-lightbox__image" alt="" draggable="false"></div></div>
    <div class="image-lightbox__footer">
      <div class="image-lightbox__controls image-lightbox__pager" hidden>
        <button type="button" aria-label="${text.previous}"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="m15 6-6 6 6 6"/></svg></button>
        <span aria-live="polite"></span>
        <button type="button" aria-label="${text.next}"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="m9 6 6 6-6 6"/></svg></button>
      </div>
      <p class="image-lightbox__caption"></p>
      <p class="image-lightbox__hint"></p>
      <p class="image-lightbox__status" role="status"></p>
    </div>`;
  document.body.append(dialog);
  const viewport = dialog.querySelector('.image-lightbox__viewport');
  const image = dialog.querySelector('.image-lightbox__image');
  const caption = dialog.querySelector('.image-lightbox__caption');
  const status = dialog.querySelector('.image-lightbox__status');
  const smaller = dialog.querySelector('.image-lightbox__smaller');
  const larger = dialog.querySelector('.image-lightbox__larger');
  const reset = dialog.querySelector('.image-lightbox__reset');
  const close = dialog.querySelector('.image-lightbox__close');
  const original = dialog.querySelector('.image-lightbox__original');
  const hint = dialog.querySelector('.image-lightbox__hint');
  const pager = dialog.querySelector('.image-lightbox__pager');
  const position = pager.querySelector('span');
  const [previous, next] = pager.querySelectorAll('button');
  let items = [];
  let index = 0;
  let source = null;
  let fitWidth = 0;
  let zoom = 1;
  let swipe = null;
  let pinch = null;
  let drag = null;

  function updateControls(loading) {
    // A button loses focus when it becomes disabled at the zoom limits.
    if ((document.activeElement === smaller && (loading || zoom <= 1)) ||
        (document.activeElement === larger && (loading || zoom >= 8))) {
      reset.focus({ preventScroll: true });
    }
    smaller.disabled = loading || zoom <= 1;
    larger.disabled = loading || zoom >= 8;
    reset.textContent = zoom === 1 ? text.fit : `${Math.round(zoom * 100)}%`;
    dialog.classList.toggle('is-zoomed', zoom > 1);
  }

  function setZoom(value, x, y) {
    if (!fitWidth) return;
    const bounds = viewport.getBoundingClientRect();
    const centerX = x ?? bounds.left + bounds.width / 2;
    const centerY = y ?? bounds.top + bounds.height / 2;
    const before = image.getBoundingClientRect();
    const ratioX = before.width ? Math.max(0, Math.min(1, (centerX - before.left) / before.width)) : 0.5;
    const ratioY = before.height ? Math.max(0, Math.min(1, (centerY - before.top) / before.height)) : 0.5;
    zoom = Math.max(1, Math.min(8, value));
    image.style.width = `${fitWidth * zoom}px`;
    const after = image.getBoundingClientRect();
    viewport.scrollLeft += after.left + after.width * ratioX - centerX;
    viewport.scrollTop += after.top + after.height * ratioY - centerY;
    updateControls(false);
  }

  function fitImage() {
    if (!dialog.open || !image.naturalWidth || !viewport.clientWidth || !viewport.clientHeight) return;
    const scale = Math.min((viewport.clientWidth - 24) / image.naturalWidth, (viewport.clientHeight - 24) / image.naturalHeight, 1);
    fitWidth = image.naturalWidth * Math.max(scale, 0.01);
    setZoom(zoom);
  }

  function displayImage(offset) {
    index = (index + offset + items.length) % items.length;
    const target = items[index];
    position.textContent = `${index + 1} / ${items.length}`;
    swipe = null;
    pinch = null;
    drag = null;
    fitWidth = 0;
    zoom = 1;
    updateControls(true);
    dialog.classList.remove('is-dragging');
    image.removeAttribute('src');
    image.style.width = '0px';
    image.alt = target.dataset.artwork || target.alt || '';
    caption.textContent = image.alt;
    caption.hidden = !image.alt;
    status.textContent = text.loading;
    const url = target.href || target.getAttribute('data-full') || target.currentSrc || target.src;
    original.href = url;
    image.src = url;
    if (image.complete && image.naturalWidth) { status.textContent = ''; fitImage(); }
  }

  function openImage(target) {
    source = target;
    const gallery = target.closest('.gallery-page');
    if (gallery) items = [...gallery.querySelectorAll('a[data-artwork]')];
    else if (target.dataset.artwork) items = [target];
    else items = [...document.querySelectorAll('.article-content img[data-image-viewer]')];
    index = items.indexOf(target);
    pager.hidden = items.length < 2;
    hint.textContent = matchMedia('(pointer: coarse)').matches ? (pager.hidden ? text.touch : text.gallery) : text.mouse;
    document.documentElement.classList.add('image-lightbox-open');
    document.body.classList.add('image-lightbox-open');
    displayImage(0);
    dialog.showModal();
    if (image.complete) fitImage();
    close.focus({ preventScroll: true });
  }

  image.addEventListener('load', () => { status.textContent = ''; fitImage(); });
  image.addEventListener('error', () => { status.textContent = text.error; });
  new ResizeObserver(fitImage).observe(viewport);
  previous.addEventListener('click', () => displayImage(-1));
  next.addEventListener('click', () => displayImage(1));
  smaller.addEventListener('click', () => setZoom(zoom / 1.5));
  larger.addEventListener('click', () => setZoom(zoom * 1.5));
  reset.addEventListener('click', () => setZoom(1));
  close.addEventListener('click', () => dialog.close());
  dialog.addEventListener('close', () => {
    if (dialog.open) return;
    document.documentElement.classList.remove('image-lightbox-open');
    document.body.classList.remove('image-lightbox-open');
    pinch = null;
    drag = null;
    if (source?.isConnected && document.activeElement === document.body) source.focus({ preventScroll: true });
    source = null;
    items = [];
    image.removeAttribute('src');
  });

  // A fitted picture can be swiped. Once zoomed, keep native panning.
  viewport.addEventListener('touchstart', event => {
    swipe = event.touches.length === 1 && zoom === 1 && items.length > 1 ? event.touches[0] : null;
    if (event.touches.length !== 2) return;
    const [a, b] = event.touches;
    pinch = { distance: Math.hypot(a.clientX - b.clientX, a.clientY - b.clientY), zoom, x: (a.clientX + b.clientX) / 2, y: (a.clientY + b.clientY) / 2 };
    event.preventDefault();
  }, { passive: false });
  viewport.addEventListener('touchmove', event => {
    // A native fling on an unscrollable image can swallow the next toolbar tap.
    if (swipe && event.cancelable) event.preventDefault();
    if (!pinch || event.touches.length !== 2) return;
    event.preventDefault();
    const [a, b] = event.touches;
    const x = (a.clientX + b.clientX) / 2;
    const y = (a.clientY + b.clientY) / 2;
    viewport.scrollLeft += pinch.x - x;
    viewport.scrollTop += pinch.y - y;
    setZoom(pinch.zoom * Math.hypot(a.clientX - b.clientX, a.clientY - b.clientY) / Math.max(pinch.distance, 1), x, y);
    pinch.x = x;
    pinch.y = y;
  }, { passive: false });
  viewport.addEventListener('touchend', event => {
    if (event.touches.length < 2) pinch = null;
    if (!swipe || event.touches.length) return;
    const end = event.changedTouches[0];
    const dx = end.clientX - swipe.clientX;
    const dy = end.clientY - swipe.clientY;
    swipe = null;
    if (zoom === 1 && Math.abs(dx) > Math.max(56, Math.abs(dy) * 2)) displayImage(dx < 0 ? 1 : -1);
  });
  viewport.addEventListener('touchcancel', () => { pinch = null; swipe = null; });
  viewport.addEventListener('gesturestart', event => event.preventDefault());
  image.addEventListener('dblclick', event => {
    if (!matchMedia('(pointer: fine)').matches) return;
    event.preventDefault();
    setZoom(zoom > 1 ? 1 : 2, event.clientX, event.clientY);
  });
  viewport.addEventListener('pointerdown', event => {
    if (event.pointerType !== 'mouse' || event.button !== 0 || event.target !== image || zoom <= 1) return;
    drag = { x: event.clientX, y: event.clientY };
    image.setPointerCapture(event.pointerId);
    dialog.classList.add('is-dragging');
    event.preventDefault();
  });
  viewport.addEventListener('pointermove', event => {
    if (!drag) return;
    viewport.scrollLeft += drag.x - event.clientX;
    viewport.scrollTop += drag.y - event.clientY;
    drag = { x: event.clientX, y: event.clientY };
  });
  for (const name of ['pointerup', 'pointercancel', 'lostpointercapture']) viewport.addEventListener(name, () => { drag = null; dialog.classList.remove('is-dragging'); });

  function enhance(root) {
    root.querySelectorAll('.article-content img').forEach(target => {
      if (target.closest('a[href]') || target.dataset.imageViewer) return;
      target.dataset.imageViewer = 'true';
      target.tabIndex = 0;
      target.setAttribute('role', 'button');
      target.setAttribute('aria-label', target.alt ? `${text.open}: ${target.alt}` : text.open);
    });
  }
  document.addEventListener('click', event => {
    if (dialog.open || event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
    const target = event.target.closest?.('.article-content img[data-image-viewer], a[data-artwork]');
    if (!target) return;
    event.preventDefault();
    openImage(target);
  });
  document.addEventListener('keydown', event => {
    if (dialog.open) {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') { event.preventDefault(); event.stopImmediatePropagation(); }
      if (event.altKey || event.ctrlKey || event.metaKey) return;
      if (zoom === 1 && items.length > 1 && ['ArrowLeft', 'ArrowRight'].includes(event.key)) {
        event.preventDefault();
        displayImage(event.key === 'ArrowRight' ? 1 : -1);
      }
      if (['+', '=', '-'].includes(event.key)) { event.preventDefault(); setZoom(event.key === '-' ? zoom / 1.5 : zoom * 1.5); }
      return;
    }
    const target = event.target.closest?.('.article-content img[data-image-viewer]');
    if (target && (event.key === 'Enter' || event.key === ' ')) { event.preventDefault(); openImage(target); }
  }, true);
  enhance(document);
  document.addEventListener('flavor:enhance', event => enhance(event.detail || document));
})();
