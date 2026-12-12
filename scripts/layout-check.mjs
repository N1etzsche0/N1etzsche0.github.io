import assert from 'node:assert/strict';
import { access, mkdir } from 'node:fs/promises';
import { chromium } from 'playwright-core';
import { serve } from './preview.mjs';

const candidates = [process.env.CHROMIUM_PATH, '/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome', '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'].filter(Boolean);
let executablePath;
for (const candidate of candidates) { try { await access(candidate); executablePath = candidate; break; } catch {} }
if (!executablePath) throw new Error('Set CHROMIUM_PATH to an installed Chromium or Chrome executable.');

const pages = ['home', 'archives', 'tags', 'tag', 'categories', 'links', 'about', '404'];
const layouts = [
  { width: 320, height: 640, theme: 'dark', routes: pages },
  { width: 375, height: 812, dpr: 3, theme: 'dark', routes: ['about', 'links'] },
  { width: 390, height: 844, dpr: 3, theme: 'light', routes: ['home', 'archives', 'tags', 'categories', 'links', 'about'] },
  { width: 768, height: 1024, theme: 'light', routes: ['home', 'tags', 'tag'] },
  { width: 820, height: 980, theme: 'dark', routes: ['home', 'archives', 'tags', 'links', 'about'] },
  { width: 1280, height: 900, dpr: 2, theme: 'dark', routes: ['home', 'archives', 'about'] },
  { width: 1440, height: 1000, theme: 'light', routes: pages },
];

// Inspect the actual boxes too. overflow-x: clip on the body can hide offscreen content.
function inspectLayout({ lang, name, root, theme }) {
  const issues = [];
  const check = (ok, message) => { if (!ok) issues.push(message); };
  const html = document.documentElement;
  check(html.lang.split('-')[0] === lang, 'Wrong page language');
  check(html.dataset.theme === theme, 'Wrong theme');
  check(document.querySelector('main h1')?.innerText.trim(), 'Missing main heading');
  check(html.scrollWidth <= innerWidth, 'Horizontal page overflow');
  check(!document.querySelector('#nav-links a[href$="/gallery/"]'), 'Removed gallery is still in navigation');
  const artwork = document.querySelector('.artwork img')?.alt || '';
  if (name === 'archives') {
    const names = lang === 'zh' ? ['宫本武藏', '佐佐木小次郎'] : ['Musashi', 'Kojiro'];
    check(names.every(person => artwork.includes(person)), 'Archive artwork should describe both characters');
  }
  if (name === 'about') {
    const scene = lang === 'zh' ? ['玛奇玛', '电影院'] : ['Makima', 'cinema'];
    check(scene.every(word => artwork.includes(word)), 'About artwork should describe Makima at the cinema');
  }
  if (name !== '404' && name !== 'categories') {
    const current = document.querySelectorAll('#nav-links [aria-current]');
    const path = name === 'tag' ? root + 'tags/' : location.pathname;
    const mode = name === 'tag' ? 'location' : 'page';
    check(current.length === 1 && current[0].pathname === path && current[0].ariaCurrent === mode &&
      current[0].offsetWidth, 'Incorrect navigation selection');
  }
  const boxes = ['.navbar__brand', '.navbar__right', '#nav-links a', 'main h1', '.hero', '.hero__bio',
    '.post-list__item', '.post-list__title', '.post-list__cover', '.archives-list__title',
    '.topic-list a', '.artwork img', '.link-spot__name', '.about-page__content', '.site-footer .container'];
  for (const element of document.querySelectorAll(boxes.join(','))) {
    const { left, right } = element.getBoundingClientRect();
    const label = element.className || element.tagName;
    check(left >= -1 && right <= innerWidth + 1, label + ' exceeds viewport');
    if (element.matches('main h1, .post-list__title, .hero__bio')) {
      // Glyphs can extend a few pixels past the line box when overflow is visible.
      check(element.clientWidth && element.scrollWidth <= element.clientWidth + 1 &&
        (getComputedStyle(element).overflowY === 'visible' || element.scrollHeight <= element.clientHeight + 1),
      label + ' text clipped');
    }
  }
  return [...new Set(issues)];
}

async function inspectArtwork({ loaded, theme, covers = true }) {
  const issues = [];
  const hero = document.querySelector('.hero');
  // A standalone image reports the actual pixels before srcset density correction.
  async function checkPixels(src, width, height) {
    if (new URL(src).origin !== location.origin || !width || !height) {
      issues.push(`missing visible local artwork: ${src}`);
      return;
    }
    const image = new Image();
    image.src = src;
    await image.decode();
    if (image.naturalWidth + 1 < width * devicePixelRatio || image.naturalHeight + 1 < height * devicePixelRatio) {
      issues.push(`${src} undersized for ${width}×${height} at ${devicePixelRatio}x`);
    }
  }

  if (hero) {
    const style = getComputedStyle(hero);
    const scene = key => {
      const path = style.getPropertyValue(key).match(/url\(["']?([^"')]+)/)[1];
      return new URL(path, location.href).href;
    };
    const choices = ['--day', '--night', '--day-hd', '--night-hd'].map(scene);
    const selected = loaded.filter(src => choices.includes(src));
    const expected = scene((theme === 'light' ? '--day' : '--night') + (devicePixelRatio > 1 ? '-hd' : ''));
    if (selected.length !== 1 || selected[0] !== expected || !style.backgroundImage.includes(expected)) {
      issues.push(`expected only ${expected}, loaded ${selected.join(', ')}`);
    }
    const width = style.backgroundSize.includes('max(') ? Math.max(hero.clientWidth * 0.78, 550) : hero.clientWidth;
    if (selected.length === 1) await checkPixels(selected[0], width, hero.clientHeight);
  }
  if (covers) {
    const images = [...document.querySelectorAll(hero ? '.post-list__cover img' : '.artwork img')];
    if (!images.length) issues.push('missing artwork');
    await Promise.all(images.map(async img => {
      img.loading = 'eager';
      await img.decode();
      if (!hero && !img.alt) issues.push('missing illustration description');
      const { width, height } = img.getBoundingClientRect();
      await checkPixels(img.currentSrc, width, height);
    }));
  }
  return issues;
}

async function checkViewer(page, label, name) {
  const open = page.locator('a[data-artwork]:visible');
  assert.equal(await open.count(), 1, label);
  const source = await open.evaluate(link => link.href);
  await open.press('Enter');
  const viewer = page.locator('.image-lightbox[open]');
  const dimensions = await viewer.locator('img').evaluate(async img => {
    await img.decode();
    return { url: img.currentSrc, width: img.naturalWidth, height: img.naturalHeight };
  });
  assert.equal(dimensions.url, source, label);
  if (name === 'categories') {
    assert.ok(dimensions.width >= 1122 && dimensions.height >= 1402, label + ' portrait is too small');
  } else {
    assert.ok(dimensions.width >= 2048, label + ' full-size illustration is too small');
  }
  assert.ok(await viewer.locator('.image-lightbox__pager').isHidden(), label);
  await page.keyboard.press('Escape');
  await page.waitForSelector('a[data-artwork]:focus', { timeout: 3000 });
}

await mkdir('.artifacts/design', { recursive: true });
const basePath = process.env.BLOG_BASE_PATH || '/';
const { server, url } = await serve({ basePath, directory: process.env.BLOG_OUTPUT_DIR || 'public', port: 0 });
const origin = new URL(url).origin;
const failures = [];
let browser;
try {
  browser = await chromium.launch({ executablePath, args: ['--no-sandbox'] });
  for (const { width, height, dpr = 1, theme, routes } of layouts) {
    const page = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: dpr,
      colorScheme: theme, reducedMotion: 'reduce', serviceWorkers: 'block' });
    await page.route('**/*', route => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
    const loaded = new Set();
    page.on('response', response => {
      if (response.ok() && response.request().resourceType() === 'image') loaded.add(response.url());
    });
    page.on('pageerror', error => failures.push(`${page.url()} ${width}px: ${error.message}`));
    for (const lang of ['zh', 'en']) {
      const root = basePath + (lang === 'en' ? 'en/' : '');
      const paths = { home: root, '404': root + 'missing-layout-page/' };
      for (const name of routes) {
        const path = paths[name] ?? root + name + '/';
        const label = `${lang}-${name}-${width}-${theme}`;
        loaded.clear();
        const response = await page.goto(new URL(path, origin).href);
        assert.equal(response.status(), name === '404' ? 404 : 200, label);
        if (name === '404') assert.match(await page.locator('main h1').innerText(), lang === 'zh' ? /404.*未找到/ : /404.*not found/i, label);
        await page.evaluate(() => document.fonts.ready);
        if (name === 'tags') {
          paths.tag = await page.locator('main a').evaluateAll((links, prefix) =>
            links.find(link => link.origin === location.origin && link.pathname.startsWith(prefix) && link.pathname !== prefix)?.pathname, root + 'tags/');
          assert.ok(paths.tag, `${label} needs a link to a tag`);
        }
        const issues = [];
        const snapshot = name === 'home' ? [320, 390, 1280, 1440].includes(width) : lang === 'zh' && [390, 1280, 1440].includes(width);
        const capture = id => page.screenshot({ path: `.artifacts/design/${id}.png`, scale: 'css' });
        const hasBanner = ['archives', 'tags', 'categories', 'links', 'about'].includes(name);
        if (name === 'home' || hasBanner) issues.push(...await page.evaluate(inspectArtwork, { loaded: [...loaded], theme }));
        if (snapshot) await capture(label);
        if ((name === 'home' || hasBanner) && [390, 1280, 1440].includes(width)) {
          await checkViewer(page, label, name);
        }
        if (name === 'home' && lang === 'zh' && [390, 1280, 1440].includes(width)) {
          const other = theme === 'light' ? 'dark' : 'light';
          loaded.clear();
          await Promise.all([
            page.waitForResponse(r => r.request().resourceType() === 'image', { timeout: 5000 }),
            page.click('#theme-toggle'),
          ]);
          issues.push(...await page.evaluate(inspectArtwork, { loaded: [...loaded], theme: other, covers: false }));
          if (width === 390) await capture('zh-home-390-dark');
          await page.click('#theme-toggle');
        }
        if (await page.locator('#hamburger').isVisible()) {
          await page.locator('#hamburger').press('Enter');
          assert.ok(await page.locator('#nav-links').isVisible(), `${label} menu did not open`);
          assert.ok(await page.locator('#nav-links a').first().evaluate(link => link === document.activeElement), `${label} first menu link not focused`);
        }
        issues.push(...await page.evaluate(inspectLayout, { name, lang, root, theme }));
        if (issues.length) failures.push(`${label} ${issues.join(', ')}`);
      }
    }
    await page.close();
  }
  const print = await browser.newPage({ viewport: { width: 820, height: 1150 }, colorScheme: 'dark' });
  await print.route('**/*', route => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
  await print.emulateMedia({ media: 'print' });
  await print.goto(new URL('p/rctf-2025-writeup/', url).href);
  assert.equal(await print.locator('.navbar:visible, .reader-actions:visible, .reading-progress:visible').count(), 0);
  const blocks = print.locator('.article-content .highlight.is-collapsed pre');
  assert.ok(await blocks.count() > 0, 'Need long blocks to check printing.');
  assert.ok(await blocks.evaluateAll(list => list.every(pre =>
    pre.clientHeight > 0 && pre.scrollHeight <= pre.clientHeight + 1 && pre.scrollWidth <= pre.clientWidth + 1
  )), 'Printed code is clipped.');
  await print.close();
  assert.ok(!failures.length, failures.join('\n'));
  console.log('Bilingual layout, navigation, artwork and heading checks passed. Screenshots saved in .artifacts/design/.');
} finally {
  await browser?.close();
  server.close();
}
