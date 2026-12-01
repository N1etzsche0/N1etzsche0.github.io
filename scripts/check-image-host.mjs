import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';

// Fetch the published bytes and compare them to the source originals. Optional
// arguments restrict the check to selected manifest keys.
const manifest = JSON.parse(await readFile('data/image_host.json', 'utf8'));
const requested = process.argv.slice(2);
for (const key of requested) assert.ok(manifest.images.includes(key), `Unknown image: ${key}`);
const images = requested.length ? requested : manifest.images;
const failures = [];
let cursor = 0;
const digest = bytes => createHash('sha256').update(bytes).digest('hex');

async function verify(key) {
  const url = new URL(key, manifest.baseURL);
  if (manifest.versions?.[key]) url.searchParams.set('v', manifest.versions[key]);
  const expected = await readFile(path.join('content/post', key));
  let lastError;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const response = await fetch(url, { signal: AbortSignal.timeout(20_000) });
      assert.equal(response.status, 200, `HTTP ${response.status}`);
      const actual = Buffer.from(await response.arrayBuffer());
      assert.equal(digest(actual), digest(expected), 'Published bytes differ from the original');
      return;
    } catch (error) { lastError = error; }
  }
  failures.push(`${key}: ${lastError.message}`);
}

await Promise.all(Array.from({ length: Math.min(6, images.length) }, async () => {
  while (cursor < images.length) await verify(images[cursor++]);
}));
if (failures.length) {
  console.error(failures.join('\n'));
  process.exitCode = 1;
} else {
  console.log(`Verified ${images.length} R2 images against the original SHA-256 hashes.`);
}
