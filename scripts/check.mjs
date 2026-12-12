import assert from 'node:assert/strict';
import { readFile, readdir, stat } from 'node:fs/promises';
import path from 'node:path';
import { gzipSync } from 'node:zlib';
import { XMLParser, XMLValidator } from 'fast-xml-parser';

const output = path.resolve(process.env.BLOG_OUTPUT_DIR || 'public');
const analyticsToken = process.env.HUGO_PARAMS_CLOUDFLAREWEBANALYTICSTOKEN?.trim() || '';
const analyticsScript = 'https://static.cloudflareinsights.com/beacon.min.js';
async function files(directory) {
  return (await Promise.all((await readdir(directory, { withFileTypes: true })).map(entry => {
    const filename = path.join(directory, entry.name);
    return entry.isDirectory() ? files(filename) : filename;
  }))).flat();
}
const all = await files(output);
const artwork = await files('assets/img/artwork');
for (const source of artwork.filter(file => file.endsWith('.webp'))) {
  const dest = path.join(output, path.relative('assets', source));
  const [original, published] = await Promise.all([readFile(source), readFile(dest)]);
  assert.ok(original.equals(published), `Artwork changed during build: ${source}`);
}
const verificationFiles = (await readdir('static')).filter(name =>
  /^google[0-9a-f]{16}\.html$/i.test(name) || /^baidu_verify_codeva-[a-z0-9]+\.html$/i.test(name));
const htmlFiles = all.filter(filename => filename.endsWith('.html') &&
  !(path.dirname(filename) === output && verificationFiles.includes(path.basename(filename))));
for (const name of verificationFiles) {
  const source = await readFile(path.join('static', name), 'utf8');
  assert.ok(source.trim(), `Empty verification file ${name}.`);
  if (/^google/i.test(name)) assert.equal(source.trim(), `google-site-verification: ${name}`, `Invalid Google verification file ${name}.`);
  assert.equal(await readFile(path.join(output, name), 'utf8'), source, `Verification file was not copied intact: ${name}`);
}
const imageHost = JSON.parse(await readFile('data/image_host.json', 'utf8'));
for (const key of imageHost.images) {
  const [slug] = key.split('/');
  let html = await readFile(path.join(output, 'p', slug, 'index.html'), 'utf8');
  if (/http-equiv=(?:"refresh"|'refresh'|refresh)/i.test(html)) {
    const canonical = html.match(/<link\b[^>]*rel=(?:"canonical"|'canonical'|canonical)[^>]*href=(?:"([^"]+)"|'([^']+)'|([^\s>]+))/)?.slice(1).find(Boolean);
    assert.ok(canonical, `Missing canonical URL for image bundle alias ${slug}`);
    const target = new URL(canonical).pathname.match(/\/p\/([^/]+)\/$/);
    assert.ok(target, `Invalid article alias for image bundle ${slug}`);
    html = await readFile(path.join(output, 'p', target[1], 'index.html'), 'utf8');
  }
  const imageURL = new URL(key, imageHost.baseURL);
  if (imageHost.versions?.[key]) imageURL.searchParams.set('v', imageHost.versions[key]);
  const url = imageURL.href;
  const tag = [...html.matchAll(/<img\b[^>]*>/g)].map(match => match[0]).find(value => value.includes(url));
  assert.ok(tag, `Missing R2 image ${key}`);
  assert.ok(tag.includes(`data-full=${url}`) || tag.includes(`data-full="${url}"`), `Lightbox must use the original image: ${key}`);
  assert.ok(!/\bsrcset=/.test(tag), `Original R2 image must not be replaced by a resized variant: ${key}`);
  await stat(path.join('content/post', key));
}
const home = await readFile(path.join(output, 'index.html'), 'utf8');
const canonical = home.match(/<link\b[^>]*rel=(?:"canonical"|'canonical'|canonical)[^>]*href=(?:"([^"]+)"|'([^']+)'|([^\s>]+))/)?.slice(1).find(Boolean);
assert.ok(canonical, 'Homepage must have a canonical URL.');
const site = new URL(canonical);
const xmlParser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: '@_',
  isArray: name => name === 'sitemap' || name === 'url',
});
async function readXML(relative) {
  const xml = await readFile(path.join(output, relative), 'utf8');
  const validation = XMLValidator.validate(xml);
  assert.equal(validation, true, `Invalid XML in ${relative}: ${JSON.stringify(validation)}`);
  return xmlParser.parse(xml);
}
const sitemapNamespace = 'http://www.sitemaps.org/schemas/sitemap/0.9';
const sitemapFiles = [['zh-CN', 'zh/sitemap.xml'], ['en', 'en/sitemap.xml']];
const sitemapIndex = (await readXML('sitemap.xml')).sitemapindex;
assert.equal(sitemapIndex?.['@_xmlns'], sitemapNamespace, 'Incorrect sitemap index namespace.');
assert.deepEqual(new Set(sitemapIndex.sitemap.map(entry => entry.loc)),
  new Set(sitemapFiles.map(([, relative]) => new URL(relative, site).href)), 'Incorrect child sitemap URLs.');
const sitemapURLs = new Map();
for (const [language, relative] of sitemapFiles) {
  const sitemap = (await readXML(relative)).urlset;
  assert.equal(sitemap?.['@_xmlns'], sitemapNamespace, `Incorrect sitemap namespace in ${relative}.`);
  const urls = sitemap.url.map(entry => entry.loc);
  assert.equal(new Set(urls).size, urls.length, `Duplicate URLs in ${relative}.`);
  for (const value of urls) {
    const url = new URL(value);
    assert.ok(url.origin === site.origin && url.pathname.startsWith(site.pathname), `URL escapes site in ${relative}: ${value}`);
    let filename = path.join(output, decodeURIComponent(url.pathname.slice(site.pathname.length)));
    if ((await stat(filename)).isDirectory()) filename = path.join(filename, 'index.html');
    await stat(filename);
  }
  sitemapURLs.set(language, new Set(urls));
}
assert.equal(await readFile(path.join(output, 'sitemap-zh.xml'), 'utf8'),
  await readFile(path.join(output, 'zh', 'sitemap.xml'), 'utf8'), 'Root Chinese sitemap must match the generated Chinese sitemap.');
const robots = await readFile(path.join(output, 'robots.txt'), 'utf8');
assert.ok(robots.split(/\r?\n/).includes(`Sitemap: ${new URL('sitemap.xml', site).href}`), 'robots.txt must advertise the sitemap index.');
for (const entry of await readdir('content/post', { withFileTypes: true })) {
  if (!entry.isDirectory()) continue;
  const directory = path.join('content/post', entry.name);
  let source;
  try { source = await readFile(path.join(directory, 'index.md'), 'utf8'); } catch { continue; }
  if (/^draft:\s*true\s*$/m.test(source.split('---', 3)[1] || '')) continue;
  const slug = source.match(/^slug:\s*["']?([^\s"']+)/m)?.[1];
  assert.ok(slug, `Missing slug in ${entry.name}`);
  await stat(path.join(directory, 'index.en.md')).catch(() => { throw new Error(`Missing English translation: ${entry.name}`); });
  const translations = [
    ['zh-CN', new URL(`p/${slug}/`, site).href, path.join(output, 'p', slug, 'index.html')],
    ['en', new URL(`en/p/${slug}/`, site).href, path.join(output, 'en', 'p', slug, 'index.html')],
  ];
  for (const [language, target, filename] of translations) {
    assert.ok(sitemapURLs.get(language).has(target), `Missing ${language} article in sitemap: ${target}`);
    const html = await readFile(filename, 'utf8');
    const links = [...html.matchAll(/<link\b[^>]*>/g)].map(match => match[0]);
    for (const [language, target] of translations) {
      const lang = new RegExp(`\\bhreflang=(?:"${language}"|'${language}'|${language})(?=[\\s>])`);
      assert.ok(links.some(link => lang.test(link) && link.includes(target)), `Missing ${language} alternate in ${filename}`);
    }
  }
}
const failures = [];
for (const filename of htmlFiles) {
  const html = await readFile(filename, 'utf8');
  const relative = path.relative(output, filename).split(path.sep).join('/').replace(/index\.html$/, '');
  const pageURL = new URL(relative, site);
  assert.ok(/<html\b[^>]*lang=/.test(html), `Missing language in ${relative}`);
  const redirect = /http-equiv=(?:"refresh"|'refresh'|refresh)/i.test(html);
  if (!redirect) assert.ok(html.includes('name=description') || html.includes('name="description"'), `Missing description in ${relative}`);
  if (!redirect) {
    const beacons = [...html.matchAll(/<script\b[^>]*>/g)].map(match => match[0]).filter(tag => tag.includes(analyticsScript));
    assert.equal(beacons.length, analyticsToken ? 1 : 0, `Unexpected Web Analytics scripts in ${relative}`);
    if (analyticsToken) assert.ok(beacons[0].includes('data-cf-beacon') && beacons[0].includes(analyticsToken), `Incorrect Web Analytics token in ${relative}`);
  }
  for (const tag of html.matchAll(/<[a-zA-Z][^>]*>/g)) {
    for (const match of tag[0].matchAll(/\b(?:href|src|data-full)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/g)) {
      const value = match.slice(1).find(value => value !== undefined);
      if (!value || value.startsWith('#') || /^(data:|mailto:|tel:)/.test(value)) continue;
      const url = new URL(value.replaceAll('&amp;', '&'), pageURL);
      if (url.origin !== site.origin) continue;
      if (!url.pathname.startsWith(site.pathname)) { failures.push(`${relative}: URL escapes base path: ${url.pathname}`); continue; }
      let target = path.join(output, decodeURIComponent(url.pathname.slice(site.pathname.length)));
      try {
        if ((await stat(target)).isDirectory()) target = path.join(target, 'index.html');
        await stat(target);
      } catch { failures.push(`${relative}: missing ${url.pathname}`); }
    }
  }
}
assert.deepEqual(failures, [], failures.join('\n'));
assert.ok(all.some(file => file.endsWith('/pagefind/pagefind.js')), 'Pagefind index was not built.');
assert.ok(all.some(file => file.endsWith('/404.html')), 'Custom 404 page was not built.');
assert.ok(!/welcome\.min|typewriter\.min/.test(home), 'Homepage must not load disabled splash or typewriter scripts.');
const styles = all.filter(file => /\/css\/.*\.[a-f0-9]{64}\.css$/.test(file));
assert.equal(styles.length, 1, 'One fingerprinted CSS file is expected.');
const css = await readFile(styles[0]);
assert.ok(gzipSync(css).length < 20_000, 'CSS exceeded the 20 kB gzip budget.');
assert.ok(gzipSync(home).length < 12_000, 'Homepage exceeded the 12 kB gzip budget.');
assert.ok(!css.toString().includes('url(/fonts/'), 'Fonts must resolve beneath the site base path.');
console.log(`Checked ${htmlFiles.length} HTML pages: local links, assets, metadata, search index and 404 passed.`);
console.log('Sitemap index, multilingual sitemaps, published article URLs and robots.txt passed.');
console.log(`Homepage ${gzipSync(home).length} B gzip; CSS ${gzipSync(css).length} B gzip; Web Analytics ${analyticsToken ? 'enabled' : 'disabled'}.`);
