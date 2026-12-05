#!/usr/bin/env node
// Compare the client a live AMS server serves with the client in a git revision.
//
//   node bin/verify-client.mjs https://ams.example.org v0.2.0
//
// It reads the import map and the wasm pin from the server's sign-in page, checks each
// pinned hash against the file at that revision (from git, so line endings and local
// edits do not matter), then downloads every pinned file and checks the bytes served.
// It needs Node 20+ and git, and must run inside a clone of the repository.
//
// What a pass means: at the moment you ran it, the server served you the code of that
// revision. It says nothing about what the server serves other people or at other times.
// See docs/CLIENT-INTEGRITY.md.
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';

const [base, rev = 'HEAD'] = process.argv.slice(2);
if (!base) {
  console.error('usage: node bin/verify-client.mjs <server-url> [git revision, default HEAD]');
  process.exit(2);
}
const sri = (bytes) => 'sha384-' + createHash('sha384').update(bytes).digest('base64');
const git = (...args) => execFileSync('git', args, { maxBuffer: 256 << 20 });

const page = await fetch(new URL('/login', base), { redirect: 'follow' });
if (!page.ok) throw new Error(`GET /login: HTTP ${page.status}`);
const html = await page.text();
const map = html.match(/<script type="importmap">([^<]*)<\/script>/);
const wasmPin = html.match(/<meta name="core-wasm-integrity" content="([^"]+)">/)?.[1];
if (!map || !wasmPin) throw new Error('The page has no import map or wasm pin; the server predates them or is not AMS.');

// Everything the page pins: modules from the import map, the wasm from its meta tag, and
// the entry scripts and stylesheet from their own integrity attributes.
const pins = new Map(Object.entries(JSON.parse(map[1]).integrity));
pins.set('/assets/core/ams_core_bg.wasm', wasmPin);
for (const [, url, hash] of html.matchAll(/(?:src|href)="(\/assets\/[^"?]+)(?:\?[^"]*)?" integrity="([^"]+)"/g)) pins.set(url, hash);

// The same files at the revision.
const expected = new Map();
for (const path of git('ls-tree', '-r', '--name-only', rev, '--', 'public/assets').toString().split('\n').filter(Boolean)) {
  if (/\.(js|wasm|css)$/.test(path)) expected.set(path.replace(/^public/, ''), sri(git('show', `${rev}:${path}`)));
}

const problems = [];
for (const [url, hash] of pins) {
  if (!expected.has(url)) problems.push(`${url}: pinned by the server, not in ${rev}`);
  else if (expected.get(url) !== hash) problems.push(`${url}: the server pins a different file than ${rev}`);
}
for (const url of expected.keys()) {
  if (/\.js$/.test(url) && !pins.has(url)) problems.push(`${url}: in ${rev}, not pinned by the server`);
}
for (const [url, hash] of pins) {
  const res = await fetch(new URL(url, base));
  const served = res.ok ? sri(new Uint8Array(await res.arrayBuffer())) : `HTTP ${res.status}`;
  if (served !== hash) problems.push(`${url}: served bytes do not match the pin (${served})`);
}

console.log(`${pins.size} files pinned by ${base}, compared with ${rev} (${git('rev-parse', rev).toString().trim()})`);
console.log(`core wasm: ${wasmPin}`);
if (problems.length) {
  for (const p of problems) console.log(`MISMATCH ${p}`);
  process.exit(1);
}
console.log('OK: every pinned file matches the revision, and the server served exactly those bytes.');
