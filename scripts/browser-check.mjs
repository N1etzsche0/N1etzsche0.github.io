import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { access, mkdir, readFile } from 'node:fs/promises';
import { chromium } from 'playwright-core';
import { serve } from './preview.mjs';

const candidates = [process.env.CHROMIUM_PATH, '/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome', '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'].filter(Boolean);
let executablePath;
for (const candidate of candidates) { try { await access(candidate); executablePath = candidate; break; } catch {} }
if (!executablePath) throw new Error('Set CHROMIUM_PATH to an installed Chromium or Chrome executable.');
const basePath = process.env.BLOG_BASE_PATH || '/';
const analyticsToken = process.env.HUGO_PARAMS_CLOUDFLAREWEBANALYTICSTOKEN?.trim() || '';
const analyticsScript = 'https://static.cloudflareinsights.com/beacon.min.js';
const paletteSource = await readFile('themes/flavor/assets/scss/_variables.scss', 'utf8');
const palettes = Object.fromEntries([...paletteSource.matchAll(/html\[data-theme="(light|dark)"\]\s*\{([^}]+)\}/g)].map(([, theme, rules]) => [theme,
  Object.fromEntries([...rules.matchAll(/(--[\w-]+):\s*([^;]+);/g)].map(([, key, value]) => [key, value.trim()]))
]));
const { server, url } = await serve({ directory: process.env.BLOG_OUTPUT_DIR || 'public', basePath, port: 0 });
let browser;
try {
  browser = await chromium.launch({ executablePath, headless: true, args: ['--no-sandbox'] });
  const createContext = async options => {
    const context = await browser.newContext(options);
    // Never send local test visits to the real analytics service.
    await context.route(analyticsScript, route => route.fulfill({ contentType: 'application/javascript', headers: { 'access-control-allow-origin': '*' }, body: '' }));
    return context;
  };
  const context = await createContext({ viewport: { width: 1440, height: 1000 }, colorScheme: 'light' });
  // Keep browser checks deterministic while exercising the real integration
  // code, including lazy loading and theme messages sent to the iframe.
  await context.route('https://giscus.app/**', async route => {
    const requested = new URL(route.request().url());
    if (requested.pathname === '/client.js') {
      return route.fulfill({ contentType: 'application/javascript', headers: { 'access-control-allow-origin': '*' }, body: `
        const frame = document.createElement('iframe');
        frame.className = 'giscus-frame';
        frame.title = 'Comments';
        frame.src = 'https://giscus.app/test-widget';
        document.querySelector('.giscus').appendChild(frame);
      ` });
    }
    return route.fulfill({ contentType: 'text/html', body: `<!doctype html><body>
      <script>addEventListener('message', event => {
        const theme = event.data?.giscus?.setConfig?.theme;
        if (theme) document.body.dataset.theme = theme;
      });</script></body>` });
  });
  const page = await context.newPage();
  const errors = [];
  const requests = [];
  page.on('pageerror', error => errors.push(error.message));
  page.on('request', request => requests.push(request.url()));
  page.on('response', response => { if (response.status() >= 400) errors.push(`${response.status()} ${response.url()}`); });
  await page.goto(url, { waitUntil: 'networkidle' });
  const checkAnalytics = async tab => {
    const beacon = tab.locator(`script[src="${analyticsScript}"]`);
    assert.equal(await beacon.count(), analyticsToken ? 1 : 0, 'Web Analytics should follow the build configuration.');
    if (analyticsToken) assert.equal(JSON.parse(await beacon.getAttribute('data-cf-beacon')).token, analyticsToken);
  };
  await checkAnalytics(page);
  assert.equal(await page.locator('#comments').count(), 0, 'The homepage should not load article comments.');
  const checkPalette = async theme => {
    const actual = await page.evaluate(keys => Object.fromEntries(keys.map(key => [key, getComputedStyle(document.documentElement).getPropertyValue(key).trim()])), Object.keys(palettes[theme]));
    assert.deepEqual(actual, palettes[theme], `The original Flavor ${theme} palette must be preserved.`);
    assert.equal(await page.locator('.navbar').evaluate(element => getComputedStyle(element).backgroundImage), 'none', 'Navigation should use the paper-like theme.');
  };
  await checkPalette('light');
  assert.equal(await page.locator('#nav-links a', { hasText: '标签' }).locator('svg[aria-hidden="true"]').count(), 1, 'Tags should have a decorative icon.');
  const navBounds = await page.evaluate(() => ({
    brand: document.querySelector('.navbar__brand').getBoundingClientRect().left,
    right: document.querySelector('.navbar__right').getBoundingClientRect().right,
    viewport: document.documentElement.clientWidth,
  }));
  assert.ok(navBounds.brand <= 48 && navBounds.viewport - navBounds.right <= 48, 'Desktop navigation should sit closer to both sides.');
  assert.equal(await page.locator('.hero__title').textContent(), '疏狂');
  assert.equal(await page.locator('.language-switch').getAttribute('href'), `${basePath}en/`);
  const englishTab = await context.newPage();
  await englishTab.goto(new URL('en/p/alictf-2026-writeup/', url).href, { waitUntil: 'networkidle' });
  await checkAnalytics(englishTab);
  assert.equal(await englishTab.locator('html').getAttribute('lang'), 'en');
  assert.equal(await englishTab.locator('meta[property="og:locale"]').getAttribute('content'), 'en_US');
  assert.ok((await englishTab.locator('meta[property="og:image"]').getAttribute('content')).endsWith('/social/alictf-2026-writeup.en.png'));
  assert.equal(await englishTab.locator('.language-switch').getAttribute('href'), `${basePath}p/alictf-2026-writeup/`);
  assert.ok((await englishTab.locator('.article-content img').first().getAttribute('src')).startsWith('https://img.shukuang.fyi/'));
  await englishTab.click('#search-btn');
  await englishTab.fill('#search-input', 'Fileury');
  const englishHit = englishTab.locator('.search-hit', { hasText: 'ALICTF 2026' }).first();
  await englishHit.waitFor({ timeout: 20_000 });
  assert.ok((await englishHit.getAttribute('href')).includes(`${basePath}en/p/alictf-2026-writeup/`));
  await englishTab.click('#search-close');
  await englishTab.setViewportSize({ width: 390, height: 844 });
  assert.equal(await englishTab.locator('#navbar').getAttribute('aria-label'), 'Main navigation');
  assert.match(await englishTab.locator('#theme-toggle').getAttribute('aria-label'), /^Switch to (light|dark) mode$/);
  await englishTab.click('#hamburger');
  assert.equal(await englishTab.locator('#hamburger').getAttribute('aria-label'), 'Close navigation menu');
  await englishTab.click('#hamburger');
  assert.equal(await englishTab.locator('#hamburger').getAttribute('aria-label'), 'Open navigation menu');
  await englishTab.close();
  const noScript = await createContext({ viewport: { width: 320, height: 640 }, javaScriptEnabled: false });
  const staticTab = await noScript.newPage();
  for (const prefix of ['', 'en/']) {
    await staticTab.goto(new URL(prefix, url).href);
    const social = staticTab.locator('.hero__social');
    assert.equal(await social.getByRole('link', { name: 'RSS' }).getAttribute('href'), `${basePath}${prefix}index.xml`);
    assert.equal(await social.getByRole('link', { name: 'GitHub' }).getAttribute('href'), 'https://github.com/N1etzsche0');
    assert.equal(await staticTab.locator('#hamburger').isVisible(), false);
    await staticTab.locator('#nav-links a[href$="/archives/"]').click();
    await staticTab.waitForURL(new URL(`${prefix}archives/`, url).href);
  }
  await noScript.close();
  const bilingualTab = await context.newPage();
  for (const [zh, en] of [
    ['tags/反序列化/', 'tags/deserialization/'],
    ['tags/内网安全/', 'tags/internal-security/'],
    ['tags/流量分析/', 'tags/traffic-analysis/'],
    ['categories/安全研究/', 'categories/security-research/'],
  ]) {
    await bilingualTab.goto(new URL(zh, url).href, { waitUntil: 'domcontentloaded' });
    await bilingualTab.locator('.language-switch').click();
    assert.equal(new URL(bilingualTab.url()).pathname, `${basePath}en/${en}`);
    await bilingualTab.locator('.language-switch').click();
    assert.equal(decodeURIComponent(new URL(bilingualTab.url()).pathname), basePath + zh);
  }
  const articleHeadings = () => bilingualTab.locator('.article-content :is(h2, h3)').evaluateAll(headings => headings.map(heading => {
    const copy = heading.cloneNode(true);
    copy.querySelector('.heading-anchor')?.remove();
    return copy.textContent.trim();
  }));
  const checkQwbAdditions = async () => {
    for (const id of ['gitlab-org', 'magic']) {
      assert.equal(await bilingualTab.locator(`.article-content h2#${id}`).count(), 1, `${id} should appear in the article.`);
      assert.equal(await bilingualTab.locator(`#toc-aside .toc a[href="#${id}"]`).count(), 1, `${id} should appear in the directory.`);
    }
    for (const name of ['gitlab-org-poc.zip', 'magic-poc.zip', 'magic-success.png']) {
      const response = await bilingualTab.request.get(new URL(`${basePath}p/qwb-2026-writeup/${name}`, url).href);
      assert.equal(response.status(), 200, `${name} should be available in both languages.`);
      assert.deepEqual(await response.body(), await readFile(`content/post/qwb-2026-writeup/${name}`), `${name} should preserve the original file.`);
    }
  };
  for (const [slug, sections] of Object.entries({ 'alictf-2026-writeup': 2, 'goad-active-directory-lab': 1, 'qwb-2026-writeup': 4, 'rctf-2025-writeup': 3, 'suctf-2025-su-ad-su-pop': 3, 'suctf-2026-su-lightnovel': 1, 'hkcert-ctf-2025-writeup': 4, 'xctf-final-2025-kingding-kinding-revenge': 2 })) {
    await bilingualTab.goto(new URL(`p/${slug}/`, url).href, { waitUntil: 'domcontentloaded' });
    assert.equal(await bilingualTab.locator('html').getAttribute('lang'), 'zh-CN');
    assert.equal(await bilingualTab.locator('meta[property="og:locale"]').getAttribute('content'), 'zh_CN');
    assert.ok((await bilingualTab.locator('meta[property="og:image"]').getAttribute('content')).endsWith(`/social/${slug}.zh.png`));
    if (slug === 'hkcert-ctf-2025-writeup') {
      assert.equal(await bilingualTab.locator('.stale-notice').count(), 0, 'Historical CTF writeups should not show the blanket expiry notice.');
      const gitDate = execFileSync('git', ['log', '-1', '--format=%cs', '--', 'content/post/web-ctf-five-challenges/index.md'], { encoding: 'utf8' }).trim();
      if (gitDate) assert.equal(await bilingualTab.locator('.post-single__meta time').nth(1).getAttribute('datetime'), gitDate, 'The updated date should follow the article Git history.');
      assert.equal(await bilingualTab.locator('.post-single__meta time').first().getAttribute('datetime'), '2025-12-21', 'The publication date must stay unchanged.');
    }
    const zhHeadings = await articleHeadings();
    assert.equal(zhHeadings.filter(text => text === (slug === 'goad-active-directory-lab' ? '实验思路' : '解题思路')).length, sections, `${slug} should introduce each approach in Chinese.`);
    assert.equal(await bilingualTab.locator('#comments').getAttribute('data-term'), `/p/${slug}/`);
    assert.equal(await bilingualTab.locator('#comments').getAttribute('data-lang'), 'zh-CN');
    if (slug === 'qwb-2026-writeup') await checkQwbAdditions();
    await bilingualTab.locator('.language-switch').click();
    assert.equal(new URL(bilingualTab.url()).pathname, `${basePath}en/p/${slug}/`);
    assert.equal(await bilingualTab.locator('html').getAttribute('lang'), 'en');
    const enHeadings = await articleHeadings();
    assert.equal(enHeadings.filter(text => text === (slug === 'goad-active-directory-lab' ? 'Lab approach' : 'Approach')).length, sections, `${slug} should introduce each approach in English.`);
    assert.equal(await bilingualTab.locator('#comments').getAttribute('data-term'), `/p/${slug}/`, 'Translations must share one discussion.');
    assert.equal(await bilingualTab.locator('#comments').getAttribute('data-lang'), 'en');
    if (slug === 'qwb-2026-writeup') await checkQwbAdditions();
    assert.equal(await bilingualTab.locator('.translation-notice').count(), 0, 'English articles should not display a translation notice.');
    await bilingualTab.locator('.language-switch').click();
    assert.equal(new URL(bilingualTab.url()).pathname, `${basePath}p/${slug}/`);
  }
  await bilingualTab.close();
  const commentTab = await context.newPage();
  await commentTab.goto(new URL('p/qwb-2026-writeup/', url).href, { waitUntil: 'networkidle' });
  assert.equal(await commentTab.locator('script[src="https://giscus.app/client.js"]').count(), 0, 'Comments should load only near the article bottom.');
  await commentTab.locator('#comments').scrollIntoViewIfNeeded();
  const commentScript = commentTab.locator('script[src="https://giscus.app/client.js"]');
  await commentScript.waitFor({ state: 'attached' });
  assert.equal(await commentScript.getAttribute('data-repo'), 'N1etzsche0/N1etzsche0.github.io');
  assert.equal(await commentScript.getAttribute('data-mapping'), 'specific');
  assert.equal(await commentScript.getAttribute('data-term'), '/p/qwb-2026-writeup/');
  assert.equal(await commentScript.getAttribute('data-strict'), '1');
  assert.equal(await commentScript.getAttribute('data-theme'), 'light');
  const commentFrame = commentTab.frameLocator('.giscus-frame').locator('body');
  await commentTab.locator('#theme-toggle').click();
  await commentFrame.waitFor({ state: 'attached' });
  await commentTab.waitForFunction(() => document.documentElement.dataset.theme === 'dark');
  await commentTab.frame({ url: 'https://giscus.app/test-widget' }).waitForFunction(() => document.body.dataset.theme === 'dark_dimmed');
  assert.equal(await commentFrame.getAttribute('data-theme'), 'dark_dimmed', 'Comments should follow the site theme.');
  for (const [width, height] of [[320, 700], [390, 844], [820, 1180], [1024, 768], [1199, 900]]) {
    await commentTab.setViewportSize({ width, height });
    await commentTab.locator('#comments').scrollIntoViewIfNeeded();
    assert.ok(await commentTab.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `Comments must fit at ${width}px.`);
    await commentTab.waitForFunction(() => document.body.classList.contains('comments-in-view'));
    assert.equal(await commentTab.locator('#to-top').evaluate(element => getComputedStyle(element).visibility), 'hidden', `Back-to-top must not cover comments at ${width}px.`);
    assert.equal(await commentTab.locator('#toc-btn').evaluate(element => getComputedStyle(element).visibility), 'hidden', `Directory must not cover comments at ${width}px.`);
  }
  await commentTab.evaluate(() => scrollTo({ top: 0, behavior: 'instant' }));
  await commentTab.waitForFunction(() => !document.body.classList.contains('comments-in-view'));
  assert.equal(await commentTab.locator('#toc-btn').evaluate(element => getComputedStyle(element).visibility), 'visible', 'Directory control should return after leaving the comments.');
  await commentTab.setViewportSize({ width: 820, height: 1180 });
  await commentTab.locator('#comments').scrollIntoViewIfNeeded();
  await commentTab.waitForFunction(() => document.body.classList.contains('comments-in-view'));
  await commentTab.locator('.language-switch').click();
  await commentTab.waitForURL(new URL('en/p/qwb-2026-writeup/#comments', url).href);
  await commentScript.waitFor({ state: 'attached' });
  assert.equal(await commentScript.getAttribute('data-term'), '/p/qwb-2026-writeup/');
  assert.equal(await commentScript.getAttribute('data-lang'), 'en');
  await commentTab.locator('.giscus-frame[title="Comments"]').waitFor({ state: 'attached' });
  await commentTab.locator('.language-switch').click();
  await commentTab.waitForURL(new URL('p/qwb-2026-writeup/#comments', url).href);
  await commentTab.locator('.giscus-frame[title="评论"]').waitFor({ state: 'attached' });
  await commentTab.goto(new URL('p/qwb-2026-writeup/?giscus=callback', url).href, { waitUntil: 'domcontentloaded' });
  await commentScript.waitFor({ state: 'attached' });
  await commentTab.close();
  const offlineComments = await createContext({ viewport: { width: 390, height: 844 } });
  await offlineComments.route('https://giscus.app/client.js', route => route.abort());
  const offlineTab = await offlineComments.newPage();
  await offlineTab.goto(new URL('p/qwb-2026-writeup/', url).href, { waitUntil: 'domcontentloaded' });
  await offlineTab.locator('#comments').scrollIntoViewIfNeeded();
  await offlineTab.locator('.comments__error').waitFor({ state: 'visible' });
  await offlineComments.close();
  assert.ok(!requests.some(request => request.includes('/pagefind/')), 'Search index loaded before search was opened.');
  assert.ok(requests.every(request => new URL(request).origin === new URL(url).origin || (analyticsToken && request === analyticsScript)), 'Unexpected external runtime dependency.');
  const homeAvatar = await page.locator('.hero__avatar').getAttribute('src');
  assert.ok(homeAvatar.endsWith('/img/avatar.svg'));
  const avatarSvg = await (await page.request.get(new URL(homeAvatar, url).href)).text();
  const embeddedAvatar = avatarSvg.match(/data:image\/webp;base64,([^"\s]+)/)?.[1];
  assert.ok(embeddedAvatar, 'The homepage avatar must contain the locally built GitHub image.');
  assert.equal(await page.locator('link[rel="icon"][sizes="32x32"]').count(), 1);
  const aboutTab = await context.newPage();
  await aboutTab.goto(new URL('about/', url).href, { waitUntil: 'networkidle' });
  assert.equal(await aboutTab.locator('#comments').count(), 0, 'Non-article pages should not display comments.');
  const aboutAvatar = await aboutTab.locator('.about-profile__avatar').getAttribute('src');
  const aboutBytes = await (await page.request.get(new URL(aboutAvatar, url).href)).body();
  assert.deepEqual(Buffer.from(embeddedAvatar, 'base64'), aboutBytes, 'Home and about must use the same avatar.');
  await aboutTab.close();
  assert.ok(await page.locator('.navbar').evaluate(element => getComputedStyle(element).fontFamily.includes('PingFang SC')), 'Navigation should use the site font stack.');
  await mkdir('.artifacts', { recursive: true });
  const label = basePath === '/' ? 'root' : 'subpath';
  await page.screenshot({ path: `.artifacts/${label}-desktop.png`, fullPage: true });
  await page.click('#theme-toggle');
  assert.equal(await page.locator('html').getAttribute('data-theme'), 'dark');
  await checkPalette('dark');
  await page.reload({ waitUntil: 'networkidle' });
  assert.equal(await page.locator('html').getAttribute('data-theme'), 'dark');
  const secondTab = await page.context().newPage();
  await secondTab.goto(url, { waitUntil: 'networkidle' });
  assert.equal(await secondTab.locator('html').getAttribute('data-theme'), 'dark', 'Theme choice should persist in a new tab.');
  await secondTab.close();
  await page.screenshot({ path: `.artifacts/${label}-dark.png`, fullPage: true });
  await page.click('#search-btn');
  assert.equal(await page.locator('.site-content').evaluate(element => element.inert), true, 'The background must be inert while search is open.');
  await page.fill('#search-input', 'Fileury');
  await page.locator('.search-hit').first().waitFor({ timeout: 20_000 });
  const hit = page.locator('.search-hit', { hasText: 'ALICTF 2026' }).first();
  await hit.waitFor();
  assert.ok((await hit.getAttribute('href')).includes(`${basePath}p/alictf-2026-writeup/`));
  await page.fill('#search-input', 'maybe_easy');
  await page.locator('.search-hit', { hasText: 'RCTF 2025' }).first().waitFor();
  await page.fill('#search-input', '强网杯');
  const aliasHit = page.locator('.search-hit', { hasText: 'QWB 2026' }).first();
  await aliasHit.waitFor({ timeout: 20_000 });
  assert.equal(await page.locator('.search-hit').first().textContent().then(text => text.includes('QWB 2026')), true, 'Competition aliases should rank their article first.');
  await page.fill('#search-input', 'Qiangwangbei');
  await page.locator('.search-hit', { hasText: 'QWB 2026' }).first().waitFor({ timeout: 20_000 });
  await page.fill('#search-input', 'mysql-shop');
  await page.locator('.search-hit__sections a[href$="#mysql-shop"]').first().waitFor({ timeout: 20_000 });
  await page.keyboard.press('ArrowDown');
  assert.ok(await page.locator('.search-hit').first().evaluate(link => link === document.activeElement));
  await page.keyboard.press('ArrowUp');
  assert.ok(await page.locator('#search-input').evaluate(input => input === document.activeElement));
  await page.fill('#search-input', '"zz000003210xxq"');
  const archiveLink = page.locator('#search-results .search-overlay__empty a');
  await archiveLink.waitFor();
  assert.equal(await archiveLink.getAttribute('href'), `${basePath}archives/`);
  assert.equal(await page.locator('.search-hit').count(), 0);
  await page.fill('#search-input', '');
  assert.equal(await page.locator('.search-hit').count(), 0);
  await page.keyboard.press('Escape');
  assert.equal(await page.locator('#search-overlay').getAttribute('aria-hidden'), 'true');
  assert.equal(await page.locator('#search-overlay').evaluate(element => element.inert), true);
  assert.equal(await page.locator('.site-content').evaluate(element => element.inert), false, 'Closing search must restore the background.');
  assert.equal(await page.locator('#search-btn').evaluate(element => element === document.activeElement), true);
  await page.keyboard.press('Control+k');
  assert.equal(await page.locator('#search-input').evaluate(element => element === document.activeElement), true);
  await page.keyboard.press('Shift+Tab');
  assert.equal(await page.locator('#search-close').evaluate(element => element === document.activeElement), true, 'Search focus must stay in the dialog.');
  await page.click('#search-close');
  assert.equal(await page.locator('#search-overlay').getAttribute('aria-hidden'), 'true');
  await page.goto(new URL('p/alictf-2026-writeup/', url).href, { waitUntil: 'networkidle' });
  assert.ok(await page.locator('.article-content pre').count());
  assert.ok(await page.locator('.highlight__copy').count(), 'Code copy buttons are missing.');
  assert.equal(await page.locator('#toc-aside').evaluate(element => element.inert), false);
  await page.waitForFunction(() => document.querySelector('#toc-aside .toc a')?.getAttribute('aria-current') === 'location');
  const secondTocLink = page.locator('#toc-aside .toc a').nth(1);
  await secondTocLink.click();
  await page.waitForFunction(() => document.querySelectorAll('#toc-aside .toc a')[1]?.getAttribute('aria-current') === 'location');
  await page.click('#toc-btn');
  assert.equal(await page.locator('#toc-aside').evaluate(element => element.inert), true, 'Hidden directory links must not receive keyboard focus.');
  await page.click('#toc-btn');
  assert.equal(await page.locator('#toc-btn').getAttribute('aria-expanded'), 'true');
  assert.equal(await page.locator('#toc-aside').evaluate(element => element.inert), false);
  await page.click('#toc-btn');
  assert.equal(await page.locator('#toc-aside').evaluate(element => element.inert), true);
  assert.equal(await page.locator('#toc-btn').evaluate(element => element === document.activeElement), true);
  await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: new URL(url).origin });
  const copy = page.locator('.highlight__copy').first();
  const expectedCode = await page.locator('.article-content pre code').first().textContent();
  await copy.click();
  await page.waitForFunction(() => document.querySelector('.highlight__copy').textContent.includes('已复制'));
  assert.equal(await page.evaluate(() => navigator.clipboard.readText()), expectedCode, 'Copy must include only code, without toolbar or line numbers.');
  await page.evaluate(() => { navigator.clipboard.writeText = async () => { throw new DOMException('Clipboard blocked', 'NotAllowedError'); }; });
  await copy.click();
  await page.waitForFunction(() => document.querySelector('.highlight__copy').textContent.includes('复制失败'));
  assert.equal(await copy.isEnabled(), true, 'A clipboard denial must allow retrying.');
  const anchor = page.locator('.heading-anchor').first();
  await anchor.focus();
  await anchor.click();
  await page.waitForFunction(() => { const top = document.querySelector('.article-content h2').getBoundingClientRect().top; return top >= 70 && top <= 130; });
  await page.evaluate(() => scrollTo({ top: document.body.scrollHeight, behavior: 'instant' }));
  await page.waitForFunction(() => getComputedStyle(document.getElementById('reading-progress')).transform === 'matrix(1, 0, 0, 1, 0, 0)');
  await page.setViewportSize({ width: 820, height: 900 });
  await page.evaluate(() => scrollTo({ top: 0, behavior: 'instant' }));
  await page.waitForFunction(() => !document.body.classList.contains('comments-in-view'));
  const articleWidth = await page.locator('.read').evaluate(element => element.getBoundingClientRect().width);
  await page.click('#toc-btn');
  assert.equal(await page.locator('#toc-aside').getAttribute('aria-modal'), 'true');
  assert.equal(await page.locator('.read').evaluate(element => element.inert), true);
  assert.equal(await page.locator('.read').evaluate(element => element.getBoundingClientRect().width), articleWidth, 'A tablet directory must preserve the reading width.');
  await page.keyboard.press('Shift+Tab');
  assert.equal(await page.locator('#toc-aside').evaluate(element => element.contains(document.activeElement)), true, 'Directory focus must stay inside the modal.');
  const targetHash = await page.locator('#toc-aside .toc a').nth(1).getAttribute('href');
  await page.locator('#toc-aside .toc a').nth(1).click();
  assert.equal(await page.locator('#toc-aside').getAttribute('aria-hidden'), 'true');
  assert.equal(await page.locator('.read').evaluate(element => element.inert), false);
  await page.waitForFunction(hash => document.getElementById(decodeURIComponent(hash.slice(1))) === document.activeElement, targetHash);
  await page.click('#toc-btn');
  await page.locator('.toc-backdrop').click({ position: { x: 10, y: 100 } });
  assert.equal(await page.locator('#toc-btn').getAttribute('aria-expanded'), 'false');
  await page.click('#toc-btn');
  await page.setViewportSize({ width: 1440, height: 1000 });
  assert.equal(await page.locator('.read').evaluate(element => element.inert), false);
  assert.equal(await page.locator('#toc-aside').getAttribute('aria-modal'), null);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.keyboard.press('Control+k');
  assert.equal(await page.locator('#toc-btn').getAttribute('aria-expanded'), 'false', 'Opening search must close the directory and restore its background.');
  assert.equal(await page.locator('#search-input').evaluate(element => element === document.activeElement), true);
  await page.keyboard.press('Escape');
  assert.equal(await page.locator('.read').evaluate(element => element.inert), false);
  for (const route of ['archives/', 'tags/', 'gallery/', 'links/', 'about/']) {
    assert.equal((await page.goto(new URL(route, url).href, { waitUntil: 'networkidle' })).status(), 200);
    assert.ok((await page.locator('h1').first().textContent()).trim());
  }
  const linkOrders = [];
  for (const random of [0, 0.999999]) {
    const linksPage = await context.newPage();
    await linksPage.addInitScript(value => { Math.random = () => value; }, random);
    await linksPage.goto(new URL('links/', url).href, { waitUntil: 'networkidle' });
    const order = () => linksPage.locator('[data-links-grid]').evaluateAll(grids => grids.map(grid => [...grid.querySelectorAll('[data-links-card]')].map(card => card.dataset.name)));
    const desktop = await order();
    await linksPage.setViewportSize({ width: 390, height: 844 });
    await linksPage.waitForTimeout(200);
    assert.deepEqual(await order(), desktop, 'Resizing should preserve the shuffled order.');
    linkOrders.push(desktop);
    await linksPage.close();
  }
  assert.ok(linkOrders[0].some(group => group.length > 1), 'The links page needs a group with multiple cards.');
  assert.notDeepEqual(linkOrders[0], linkOrders[1], 'Different random choices should produce different link orders.');
  assert.deepEqual(linkOrders[0].map(group => [...group].sort()), linkOrders[1].map(group => [...group].sort()), 'Shuffling must keep all cards in their original groups.');
  const scrollPage = await context.newPage();
  await scrollPage.goto(new URL('p/rctf-2025-writeup/', url).href, { waitUntil: 'domcontentloaded' });
  await scrollPage.evaluate(() => {
    const article = document.querySelector('.article-content');
    for (const [id, value] of [['wheel-short', 'short code'], ['wheel-tall', Array(100).fill('a short line').join('\n')], ['wheel-wide', 'a'.repeat(500)]].reverse()) {
      const pre = document.createElement('pre');
      pre.id = id;
      const code = document.createElement('code');
      code.textContent = value;
      pre.append(code);
      article.prepend(pre);
    }
    document.dispatchEvent(new CustomEvent('flavor:enhance', { detail: article }));
  });
  const aimAt = async selector => {
    const pre = scrollPage.locator(selector);
    await pre.evaluate(element => element.scrollIntoView({ block: 'center', behavior: 'instant' }));
    const bounds = await pre.boundingBox();
    await scrollPage.mouse.move(bounds.x + bounds.width / 2, bounds.y + bounds.height / 2);
    return pre;
  };
  const shortCode = await aimAt('#wheel-short');
  assert.equal(await shortCode.evaluate(element => element.scrollHeight <= element.clientHeight && element.scrollWidth <= element.clientWidth), true);
  let pageY = await scrollPage.evaluate(() => scrollY);
  await scrollPage.mouse.wheel(0, 180);
  await scrollPage.waitForFunction(previous => scrollY > previous, pageY);
  const tallCode = await aimAt('#wheel-tall');
  const tallToggle = scrollPage.locator('#wheel-tall').locator('xpath=ancestor::div[contains(concat(" ", normalize-space(@class), " "), " highlight ")]').locator('.code-fold');
  assert.equal(await tallToggle.getAttribute('aria-expanded'), 'false', 'Long code should start collapsed.');
  assert.equal(await tallCode.evaluate(element => getComputedStyle(element).overflowY), 'hidden');
  const tallCopy = scrollPage.locator('#wheel-tall').locator('xpath=ancestor::div[contains(concat(" ", normalize-space(@class), " "), " highlight ")]').locator('.highlight__copy');
  await tallCopy.click();
  assert.equal(await scrollPage.evaluate(() => navigator.clipboard.readText()), Array(100).fill('a short line').join('\n'), 'Copy should include every line while collapsed.');
  await tallToggle.click();
  assert.equal(await tallToggle.getAttribute('aria-expanded'), 'true');
  await aimAt('#wheel-tall');
  await tallCode.evaluate(element => { element.scrollTop = 0; });
  await scrollPage.mouse.wheel(0, 180);
  await scrollPage.waitForFunction(() => document.querySelector('#wheel-tall').scrollTop > 0);
  const down = await tallCode.evaluate(element => element.scrollTop);
  await scrollPage.mouse.wheel(0, -90);
  await scrollPage.waitForFunction(previous => document.querySelector('#wheel-tall').scrollTop < previous, down);
  await tallCode.evaluate(element => { element.scrollTop = element.scrollHeight; });
  pageY = await scrollPage.evaluate(() => scrollY);
  await scrollPage.mouse.wheel(0, 180);
  await scrollPage.waitForFunction(previous => scrollY > previous, pageY);
  const wideCode = await aimAt('#wheel-wide');
  assert.equal(await wideCode.evaluate(element => element.scrollWidth > element.clientWidth && element.scrollHeight <= element.clientHeight), true);
  pageY = await scrollPage.evaluate(() => scrollY);
  await scrollPage.mouse.wheel(0, 100);
  await scrollPage.waitForFunction(previous => scrollY > previous, pageY);
  await aimAt('#wheel-wide');
  await scrollPage.mouse.wheel(180, 0);
  await scrollPage.waitForFunction(() => document.querySelector('#wheel-wide').scrollLeft > 0);
  assert.equal(await tallCode.getAttribute('aria-label'), '代码，可纵向滚动');
  assert.equal(await wideCode.getAttribute('aria-label'), '代码，可横向滚动');
  await scrollPage.close();
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(url, { waitUntil: 'networkidle' });
  await page.click('#search-btn');
  assert.equal(await page.locator('#search-input').evaluate(element => getComputedStyle(element).fontSize), '16px', 'The phone search field should not trigger iOS input zoom.');
  await page.fill('#search-input', 'Fileury');
  await page.locator('.search-hit', { hasText: 'ALICTF 2026' }).first().waitFor({ timeout: 20_000 });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'Mobile search must fit the viewport.');
  await page.keyboard.press('Escape');
  await page.click('#hamburger');
  assert.ok((await page.locator('#nav-links').getAttribute('class')).includes('is-open'));
  assert.equal(await page.locator('#hamburger').getAttribute('aria-expanded'), 'true');
  await page.keyboard.press('Escape');
  assert.equal(await page.locator('#hamburger').getAttribute('aria-expanded'), 'false');
  assert.equal(await page.locator('#hamburger').evaluate(element => element === document.activeElement), true);
  await page.click('#hamburger');
  await page.locator('.site-footer__copy').click();
  assert.equal(await page.locator('#hamburger').getAttribute('aria-expanded'), 'false', 'Outside click should close the mobile menu.');
  await page.click('#hamburger');
  await page.locator('#nav-links a', { hasText: '归档' }).click();
  await page.waitForURL(`**${basePath}archives/`);
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'Mobile layout overflows.');
  await page.goto(url, { waitUntil: 'networkidle' });
  await page.screenshot({ path: `.artifacts/${label}-mobile.png`, fullPage: true });
  assert.deepEqual(errors, []);
  const response = await page.goto(new URL('missing-page/', url).href);
  assert.equal(response.status(), 404);
  assert.ok((await page.locator('h1').textContent()).includes('404'));
  const blocked = await createContext({ viewport: { width: 390, height: 844 }, colorScheme: 'light' });
  await blocked.addInitScript(() => {
    for (const name of ['localStorage', 'sessionStorage']) Object.defineProperty(window, name, { get() { throw new DOMException('Storage blocked', 'SecurityError'); } });
  });
  const restricted = await blocked.newPage();
  const storageErrors = [];
  restricted.on('pageerror', error => storageErrors.push(error.message));
  await restricted.goto(url, { waitUntil: 'networkidle' });
  await restricted.click('#theme-toggle');
  assert.equal(await restricted.locator('html').getAttribute('data-theme'), 'dark');
  await restricted.click('#hamburger');
  assert.equal(await restricted.locator('#hamburger').getAttribute('aria-expanded'), 'true');
  assert.deepEqual(storageErrors, [], 'Blocked browser storage must not break theme or navigation.');
  await blocked.close();
  for (const language of ['', 'en/']) {
    const retryContext = await createContext({ viewport: { width: 390, height: 844 } });
    let indexRequests = 0;
    await retryContext.route('**/*.pf_meta', route => ++indexRequests === 1 ? route.abort() : route.continue());
    const retryPage = await retryContext.newPage();
    await retryPage.goto(new URL(`${language}p/qwb-2026-writeup/`, url).href, { waitUntil: 'domcontentloaded' });
    await retryPage.click('#search-btn');
    await retryPage.fill('#search-input', 'Fileury');
    await retryPage.getByText(language ? 'Search is temporarily unavailable. Please try again later.' : '搜索暂时不可用，请稍后重试。').waitFor({ timeout: 20_000 });
    await retryPage.fill('#search-input', 'MHGA');
    const recovered = retryPage.locator('.search-hit', { hasText: 'ALICTF 2026' }).first();
    await recovered.waitFor({ timeout: 20_000 });
    assert.ok((await recovered.getAttribute('href')).includes(`${basePath}${language}p/alictf-2026-writeup/`), 'Search should recover after a transient index error.');
    await retryContext.close();
  }
  const moduleRetryContext = await createContext({ viewport: { width: 820, height: 1180 } });
  let moduleRequests = 0;
  await moduleRetryContext.route('**/pagefind/pagefind.js*', route => ++moduleRequests === 1 ? route.abort() : route.continue());
  const moduleRetryPage = await moduleRetryContext.newPage();
  await moduleRetryPage.goto(new URL('p/qwb-2026-writeup/', url).href, { waitUntil: 'domcontentloaded' });
  await moduleRetryPage.click('#search-btn');
  await moduleRetryPage.getByText('搜索暂时不可用，请稍后重试。').waitFor({ timeout: 20_000 });
  await moduleRetryPage.fill('#search-input', 'Fileury');
  await moduleRetryPage.locator('.search-hit', { hasText: 'ALICTF 2026' }).first().waitFor({ timeout: 20_000 });
  assert.ok(moduleRequests > 1, 'A failed search module import should be retried.');
  await moduleRetryContext.close();
  for (const [slug, headings] of [
    ['alictf-2026-writeup', ['Fileury', 'MHGA']],
    ['rctf-2025-writeup', ['RootKB', 'RootKB–', 'maybe_easy']],
  ]) {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto(new URL(`p/${slug}/`, url).href, { waitUntil: 'networkidle' });
    assert.equal(await page.locator('#toc-aside').getAttribute('aria-hidden'), 'false');
    assert.equal(await page.locator('#toc-aside').evaluate(element => element.inert), false);
    const bounds = await page.evaluate(() => ({
      article: document.querySelector('.read').getBoundingClientRect().right,
      toc: document.querySelector('#toc-aside').getBoundingClientRect().left,
    }));
    assert.ok(bounds.article <= bounds.toc + 1, 'The desktop directory must not cover the article.');
    if (slug === 'alictf-2026-writeup') {
      for (const width of [1200, 1280, 1440, 1920, 2560]) {
        await page.setViewportSize({ width, height: 900 });
        await page.waitForTimeout(250);
        const layout = await page.evaluate(() => ({
          article: document.querySelector('.read').getBoundingClientRect().toJSON(),
          header: document.querySelector('.post-single__header').getBoundingClientRect().toJSON(),
          toc: document.querySelector('#toc-aside').getBoundingClientRect().toJSON(),
          pageWidth: document.documentElement.scrollWidth,
        }));
        assert.ok(layout.article.width > 800, `Article should use more space at ${width}px.`);
        assert.ok(layout.article.right <= layout.toc.left + 1, `Directory covers the article at ${width}px.`);
        if (width >= 1440) assert.ok(layout.toc.left - layout.article.right >= 40, `Directory needs breathing room at ${width}px.`);
        assert.ok(width - layout.toc.right <= 32, `Directory should stay close to the right edge at ${width}px.`);
        assert.ok(Math.abs(layout.header.width - (layout.article.width - 48)) < 2, 'Article header should use the available content width.');
        assert.ok(layout.pageWidth <= width, `Page overflows at ${width}px.`);
      }
      await page.setViewportSize({ width: 1024, height: 768 });
      await page.waitForFunction(() => document.getElementById('toc-btn').getAttribute('aria-expanded') === 'false');
      await page.setViewportSize({ width: 1440, height: 900 });
      await page.waitForFunction(() => document.getElementById('toc-btn').getAttribute('aria-expanded') === 'true');
      await page.locator('#toc-btn').click();
      await page.setViewportSize({ width: 1024, height: 768 });
      await page.setViewportSize({ width: 1440, height: 900 });
      assert.equal(await page.locator('#toc-btn').getAttribute('aria-expanded'), 'false', 'A manually closed directory should stay closed after resizing.');
      await page.locator('#toc-btn').click();
    }
    for (const heading of headings) assert.equal(await page.locator('#toc-aside .toc a').getByText(heading, { exact: true }).count(), 1);
    if (slug === 'rctf-2025-writeup') {
      const code = page.locator('.article-content pre').first();
      assert.ok(await code.evaluate(element => element.scrollHeight > element.clientHeight), 'Long code samples must be collapsed initially.');
    }
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(await page.locator('#toc-aside').getAttribute('aria-hidden'), 'true');
    await page.click('#toc-btn');
    assert.equal(await page.locator('#toc-aside').getAttribute('aria-modal'), 'true');
    const branch = page.locator('.toc-branch-toggle').first();
    assert.equal(await branch.isVisible(), true);
    const initialState = await branch.getAttribute('aria-expanded');
    await branch.click();
    assert.notEqual(await branch.getAttribute('aria-expanded'), initialState, 'Mobile sections should expand and collapse.');
    await page.locator('#toc-aside .toc a').getByText(headings[0], { exact: true }).click();
    assert.equal(await page.locator('#toc-aside').getAttribute('aria-hidden'), 'true');
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  }
  // Exercise native touch gestures on a narrow phone, not just a resized desktop viewport.
  const phone = await createContext({ viewport: { width: 320, height: 700 }, isMobile: true, hasTouch: true, deviceScaleFactor: 1 });
  await phone.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: new URL(url).origin });
  const originalScreenshot = await readFile('content/post/qwb-2026-writeup/magic-success.png');
  await phone.route('https://img.shukuang.fyi/**', route => route.fulfill({ status: 200, contentType: 'image/png', body: originalScreenshot }));
  const mobile = await phone.newPage();
  const mobileErrors = [];
  mobile.on('pageerror', error => mobileErrors.push(error.message));
  await mobile.goto(new URL('p/goad-active-directory-lab/', url).href, { waitUntil: 'domcontentloaded' });
  await mobile.locator('#toc-btn').tap();
  await mobile.waitForFunction(() => document.getElementById('toc-aside').getBoundingClientRect().right <= innerWidth + 1);
  const branches = await mobile.locator('.toc-branch-toggle').evaluateAll(buttons => buttons.map(button => {
    const bounds = button.getBoundingClientRect();
    return { width: bounds.width, height: bounds.height, top: bounds.top, bottom: bounds.bottom };
  }));
  assert.ok(branches.length > 1);
  for (const [index, branch] of branches.entries()) {
    assert.ok(branch.width >= 43.9 && branch.height >= 43.9, 'Directory toggles need phone-sized touch targets.');
    if (index) assert.ok(branch.top >= branches[index - 1].bottom - 1, 'Directory toggle touch targets must not overlap.');
  }
  await mobile.locator('#toc-close').tap();
  const gallery = mobile.locator('.article-content img[data-image-viewer]');
  await gallery.first().tap();
  const checkViewerControls = async count => {
    const controls = mobile.locator('.image-lightbox__controls:visible');
    assert.equal(await controls.count(), count, 'Only galleries should have pagination controls.');
    assert.ok(await controls.evaluateAll(groups => groups.every(group => {
      const rect = group.getBoundingClientRect();
      return rect.left >= 0 && rect.right <= innerWidth;
    })), 'Image controls should fit the screen.');
  };
  await checkViewerControls(2);
  const displayed = mobile.locator('.image-lightbox__image');
  for (const [key, index] of [['ArrowRight', 1], ['ArrowLeft', 0]]) {
    await mobile.keyboard.press(key);
    await displayed.evaluate(image => image.decode());
    const expected = await gallery.nth(index).getAttribute('data-full');
    assert.equal(await displayed.getAttribute('src'), expected, `${key} should show the corresponding full-size image.`);
    assert.equal(await mobile.locator('.image-lightbox__original').getAttribute('href'), expected);
  }
  await mobile.keyboard.press('Escape');
  await mobile.setViewportSize({ width: 375, height: 812 });
  await mobile.goto(new URL('p/qwb-2026-writeup/', url).href, { waitUntil: 'domcontentloaded' });
  await mobile.locator('#search-btn').tap();
  await mobile.fill('#search-input', 'mysql-shop');
  await mobile.locator('.search-hit__sections a[href$="#mysql-shop"]').first().tap();
  await mobile.waitForURL(new URL('p/qwb-2026-writeup/#mysql-shop', url).href);
  assert.equal(await mobile.locator('#search-overlay').getAttribute('aria-hidden'), 'true');
  await mobile.waitForFunction(() => {
    const heading = document.getElementById('mysql-shop').getBoundingClientRect();
    const toolbar = document.getElementById('toc-btn').getBoundingClientRect();
    return heading.top >= toolbar.bottom && heading.top <= toolbar.bottom + 32;
  });
  const mobileBlock = mobile.locator('.highlight').filter({ has: mobile.locator('.code-fold') }).first();
  const mobileCode = mobileBlock.locator('pre');
  const client = await phone.newCDPSession(mobile);
  const touch = (type, points) => client.send('Input.dispatchTouchEvent', { type, touchPoints: points.map(([x, y], id) => ({ x, y, id })) });
  const swipe = async (x1, y1, x2, y2) => {
    await touch('touchStart', [[x1, y1]]);
    for (const fraction of [1 / 3, 2 / 3, 1]) await touch('touchMove', [[x1 + (x2 - x1) * fraction, y1 + (y2 - y1) * fraction]]);
    await touch('touchEnd', []);
    await mobile.waitForTimeout(350);
  };
  await mobileCode.evaluate(element => element.scrollIntoView({ block: 'center', behavior: 'instant' }));
  let rect = await mobileCode.boundingBox();
  let previous = await mobile.evaluate(() => scrollY);
  await swipe(rect.x + rect.width / 2, rect.y + rect.height * 0.75, rect.x + rect.width / 2, rect.y + rect.height * 0.3);
  assert.ok(await mobile.evaluate(() => scrollY) > previous, 'A vertical swipe on folded code should scroll the page.');
  await mobileCode.evaluate(element => element.scrollIntoView({ block: 'center', behavior: 'instant' }));
  rect = await mobileCode.boundingBox();
  await swipe(rect.x + rect.width * 0.8, rect.y + rect.height / 2, rect.x + rect.width * 0.25, rect.y + rect.height / 2);
  assert.ok(await mobileCode.evaluate(element => element.scrollLeft) > 0, 'Wide code should scroll sideways on touch.');
  assert.equal(await mobileBlock.locator('.code-scroll-hint').isVisible(), true);
  const completeCode = await mobileCode.locator('code').textContent();
  await mobileBlock.locator('.highlight__copy').tap();
  assert.equal(await mobile.evaluate(() => navigator.clipboard.readText()), completeCode, 'Phone copy must include folded lines.');
  await mobileBlock.locator('.code-fold').tap();
  assert.equal(await mobileCode.evaluate(element => element.scrollHeight === element.clientHeight && getComputedStyle(element).maxHeight === 'none'), true, 'Expanded phone code should not trap vertical scrolling.');
  assert.equal(await mobileBlock.locator('.code-fold-top').isVisible(), true);
  await mobileCode.evaluate(element => element.scrollIntoView({ block: 'center', behavior: 'instant' }));
  rect = await mobileCode.boundingBox();
  previous = await mobile.evaluate(() => scrollY);
  await swipe(rect.x + rect.width / 2, 550, rect.x + rect.width / 2, 400);
  assert.ok(await mobile.evaluate(() => scrollY) > previous, 'A vertical swipe on expanded code should scroll the page.');
  await mobileBlock.locator('.code-fold-top').tap();
  assert.equal(await mobileBlock.locator('.code-fold').getAttribute('aria-expanded'), 'false');
  const mobileImage = mobile.locator('.article-content img').first();
  const imageUrl = await mobileImage.getAttribute('data-full');
  await mobileImage.tap();
  const viewer = mobile.locator('.image-lightbox');
  const viewport = viewer.locator('.image-lightbox__viewport');
  await viewer.locator('img').evaluate(image => image.decode());
  assert.equal(await viewer.getAttribute('open'), '');
  assert.equal(await viewer.locator('.image-lightbox__original').getAttribute('href'), imageUrl, 'The viewer must use the original image URL.');
  assert.equal(await mobile.locator('html').evaluate(element => getComputedStyle(element).overflow), 'hidden');
  rect = await viewport.boundingBox();
  const x = rect.x + rect.width / 2;
  const y = rect.y + rect.height / 2;
  await touch('touchStart', [[x - 30, y], [x + 30, y]]);
  await touch('touchMove', [[x - 80, y], [x + 80, y]]);
  await touch('touchEnd', []);
  assert.notEqual(await viewer.locator('.image-lightbox__reset').textContent(), '适屏', 'A pinch should zoom the original image.');
  previous = await viewport.evaluate(element => element.scrollLeft);
  await swipe(x + 80, y, x - 60, y);
  assert.ok(await viewport.evaluate(element => element.scrollLeft) > previous, 'A zoomed image should pan with one finger.');
  await viewer.locator('.image-lightbox__reset').tap();
  assert.equal(await viewer.locator('.image-lightbox__reset').textContent(), '适屏');
  await mobile.keyboard.press('Escape');
  assert.equal(await viewer.getAttribute('open'), null);
  assert.equal(await mobileImage.evaluate(element => element === document.activeElement), true, 'Closing the viewer should restore focus.');
  assert.notEqual(await mobile.locator('html').evaluate(element => getComputedStyle(element).overflow), 'hidden');
  await mobile.keyboard.press('Enter');
  assert.equal(await viewer.getAttribute('open'), '', 'An article image should also open from the keyboard.');
  await mobile.keyboard.press('Escape');
  await mobile.goto(new URL('en/p/qwb-2026-writeup/', url).href, { waitUntil: 'domcontentloaded' });
  await mobile.locator('.article-content img').first().tap();
  await mobile.locator('.image-lightbox__image').evaluate(image => image.decode());
  assert.equal(await mobile.locator('.image-lightbox').getAttribute('aria-label'), 'Image viewer');
  assert.equal(await mobile.locator('.image-lightbox__reset').textContent(), 'Fit');
  await mobile.locator('.image-lightbox__larger').tap();
  assert.equal(await mobile.locator('.image-lightbox__reset').textContent(), '150%');
  await mobile.locator('.image-lightbox__close').tap();
  await mobile.setViewportSize({ width: 844, height: 390 });
  const landscapeBlock = mobile.locator('.highlight').filter({ has: mobile.locator('.code-fold') }).first();
  await landscapeBlock.locator('.code-fold').tap();
  assert.equal(await landscapeBlock.locator('pre').evaluate(element => getComputedStyle(element).maxHeight), 'none', 'Landscape touch devices should also scroll expanded code with the page.');
  await mobile.locator('.article-content img').first().tap();
  await checkViewerControls(1);
  await mobile.locator('.image-lightbox__close').tap();
  await mobile.setViewportSize({ width: 390, height: 844 });
  await mobile.goto(new URL('gallery/', url).href);
  const portraits = mobile.locator('.gallery-grid__item');
  const makima = portraits.filter({ hasText: '玛奇玛' });
  const reze = portraits.filter({ hasText: '蕾塞' });
  const makimaURL = await makima.evaluate(link => link.href);
  const rezeURL = await reze.evaluate(link => link.href);
  await makima.tap();
  await displayed.evaluate(image => image.decode());
  await swipe(285, 350, 95, 350);
  await displayed.evaluate(image => image.decode());
  assert.equal(await displayed.getAttribute('src'), rezeURL, 'Swipe should show the next full-size artwork.');
  await viewer.locator('.image-lightbox__larger').tap();
  assert.equal(await viewer.locator('.image-lightbox__reset').textContent(), '150%', 'Zoom should respond immediately after switching images.');
  await swipe(100, 350, 280, 350);
  assert.equal(await displayed.getAttribute('src'), rezeURL, 'Dragging a zoomed image should not change artwork.');
  await viewer.locator('.image-lightbox__reset').tap();
  await swipe(100, 350, 280, 350);
  assert.equal(await displayed.getAttribute('src'), makimaURL);
  await viewer.locator('.image-lightbox__close').tap();
  assert.deepEqual(mobileErrors, [], 'Phone reading interactions should not produce script errors.');
  await phone.close();

  const tablet = await createContext({ viewport: { width: 1366, height: 1024 }, isMobile: true, hasTouch: true, reducedMotion: 'reduce' });
  const tabletPage = await tablet.newPage();
  await tabletPage.goto(new URL('p/goad-active-directory-lab/', url).href, { waitUntil: 'domcontentloaded' });
  assert.equal(await tabletPage.locator('#toc-aside').getAttribute('aria-modal'), null, 'A wide tablet should retain the sidebar without covering the article.');
  const tabletToggle = tabletPage.locator('.toc-branch-toggle').first();
  assert.equal(await tabletToggle.isVisible(), true, 'Wide touch screens need collapsible directory groups.');
  assert.ok(await tabletToggle.evaluate(element => element.offsetWidth >= 44 && element.offsetHeight >= 44));
  const tabletLink = tabletPage.locator('#toc-aside .toc a').first();
  assert.ok(await tabletLink.evaluate(element => element.offsetHeight >= 44), 'Sidebar links must remain touch-friendly on wide tablets.');
  await tabletToggle.tap();
  assert.equal(await tabletToggle.getAttribute('aria-expanded'), 'true');
  await tabletToggle.tap();
  assert.equal(await tabletToggle.getAttribute('aria-expanded'), 'false');
  const nestedHash = await tabletPage.locator('.toc nav > ul > li').filter({ has: tabletToggle }).locator('ul a').first().getAttribute('href');
  await tabletPage.evaluate(hash => {
    const heading = document.getElementById(decodeURIComponent(hash.slice(1)));
    scrollTo({ top: scrollY + heading.getBoundingClientRect().top - 90, behavior: 'instant' });
  }, nestedHash);
  await tabletPage.waitForFunction(() => document.querySelector('.toc-branch-toggle')?.getAttribute('aria-expanded') === 'true');
  await tablet.close();

  const large = await createContext({ viewport: { width: 1280, height: 600 }, reducedMotion: 'reduce' });
  const portraitOriginal = await readFile('content/post/suctf-2026-su-lightnovel/figure-01.jpeg');
  await large.route('https://img.shukuang.fyi/**', route => {
    const portrait = new URL(route.request().url()).pathname.endsWith('/suctf-2026-su-lightnovel/figure-01.jpeg');
    return route.fulfill({ status: 200, contentType: portrait ? 'image/jpeg' : 'image/png', body: portrait ? portraitOriginal : originalScreenshot });
  });
  const desktopPage = await large.newPage();
  const desktopErrors = [];
  desktopPage.on('pageerror', error => desktopErrors.push(error.message));
  await desktopPage.goto(new URL('p/qwb-2026-writeup/', url).href, { waitUntil: 'domcontentloaded' });
  const desktopBlock = desktopPage.locator('.highlight').filter({ has: desktopPage.locator('.code-fold') }).first();
  await desktopBlock.locator('.code-fold').click();
  assert.ok(await desktopBlock.evaluate(element => element.getBoundingClientRect().height <= innerHeight - 70), 'Expanded code controls should fit on a short laptop screen.');
  const desktopImage = desktopPage.locator('.article-content img').first();
  await desktopImage.click();
  const desktopViewer = desktopPage.locator('.image-lightbox');
  const displayedImage = desktopViewer.locator('img');
  const desktopViewport = desktopViewer.locator('.image-lightbox__viewport');
  await displayedImage.evaluate(element => element.decode());
  assert.equal(await desktopViewer.locator('.image-lightbox__original').getAttribute('href'), await desktopImage.getAttribute('data-full'));
  await desktopPage.keyboard.press('Control+k');
  assert.equal(await desktopViewer.getAttribute('open'), '');
  assert.equal(await desktopPage.locator('#toc-btn').getAttribute('aria-expanded'), 'true');
  assert.equal(await desktopPage.locator('#search-overlay').getAttribute('aria-hidden'), 'true');
  await desktopPage.keyboard.press('Escape');
  assert.equal(await desktopViewer.getAttribute('open'), null, 'Escape should close the image, not the desktop directory.');
  assert.equal(await desktopPage.locator('#toc-btn').getAttribute('aria-expanded'), 'true');
  await desktopImage.click();
  await displayedImage.evaluate(element => element.decode());
  await displayedImage.dblclick();
  assert.equal(await desktopViewer.locator('.image-lightbox__reset').textContent(), '200%', 'Double-click should zoom around the image.');
  const viewBounds = await desktopViewport.boundingBox();
  const previousX = await desktopViewport.evaluate(element => element.scrollLeft);
  await desktopPage.mouse.move(viewBounds.x + viewBounds.width / 2 + 70, viewBounds.y + viewBounds.height / 2);
  await desktopPage.mouse.down();
  await desktopPage.mouse.move(viewBounds.x + viewBounds.width / 2 - 70, viewBounds.y + viewBounds.height / 2, { steps: 5 });
  await desktopPage.mouse.up();
  assert.ok(await desktopViewport.evaluate(element => element.scrollLeft) > previousX, 'A zoomed image should pan by dragging with the mouse.');
  await displayedImage.dblclick();
  assert.equal(await desktopViewer.locator('.image-lightbox__reset').textContent(), '适屏', 'A second double-click should restore the fitted image.');
  await desktopViewer.locator('.image-lightbox__close').click();
  await desktopPage.goto(new URL('p/suctf-2026-su-lightnovel/', url).href, { waitUntil: 'domcontentloaded' });
  const portrait = desktopPage.locator('.article-content img.article-content-image--portrait').first();
  await portrait.scrollIntoViewIfNeeded();
  await portrait.evaluate(element => element.decode());
  assert.ok(await portrait.evaluate(element => element.getBoundingClientRect().height <= innerHeight * 0.76 + 1), 'Portrait images should fit comfortably on short screens.');
  await portrait.click();
  const portraitViewer = desktopPage.locator('.image-lightbox__image');
  await portraitViewer.evaluate(element => element.decode());
  assert.equal(await portraitViewer.getAttribute('src'), await portrait.getAttribute('data-full'), 'Portrait viewing must use the original image.');
  await desktopPage.setViewportSize({ width: 1920, height: 1080 });
  await desktopPage.waitForFunction(() => {
    const image = document.querySelector('.image-lightbox__image').getBoundingClientRect();
    const view = document.querySelector('.image-lightbox__viewport').getBoundingClientRect();
    return image.width <= view.width && image.height <= view.height;
  });
  await desktopPage.locator('.image-lightbox__close').click();
  assert.deepEqual(desktopErrors, [], 'Desktop reading interactions should not produce script errors.');
  await large.close();
  console.log(`Browser checks passed at ${basePath}: bilingual comments and theme, lazy search, keyboard focus, mobile layout, code copy, responsive directory, all pages and 404.`);
} finally {
  await browser?.close();
  await new Promise(resolve => server.close(resolve));
}
