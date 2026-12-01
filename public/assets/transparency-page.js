// Public key-transparency viewer: recompute the Merkle root from every leaf and check the signed head.
import { mountAllNoise } from './noise.js';
import { leafHash } from './transparency.js';
import { h, icon, number } from './dom.js';

mountAllNoise();

const toHex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');

async function sha256(...parts) {
  const buf = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { buf.set(p, o); o += p.length; }
  return new Uint8Array(await crypto.subtle.digest('SHA-256', buf));
}

async function merkleRoot(leaves) {
  if (leaves.length === 0) return sha256(new Uint8Array(0));
  if (leaves.length === 1) return leaves[0];
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return sha256(new Uint8Array([1]), await merkleRoot(leaves.slice(0, k)), await merkleRoot(leaves.slice(k)));
}

const { head, entries } = await (await fetch('/api/transparency/entries')).json();
const leaves = await Promise.all(entries.map((e) => leafHash(e.payload)));
const recomputed = toHex(await merkleRoot(leaves));
const complete = entries.length === head.tree_size;
const matches = complete && recomputed === head.root_hash;

const stat = (cls, value, label) => h('div', { class: `stat ${cls}` }, h('b', {}, value), h('span', {}, label));
document.getElementById('tlog-stats').replaceChildren(
  stat('teal', number(head.tree_size), 'key bindings logged'),
  stat('indigo', head.root_hash.slice(0, 8), 'current root hash'),
  stat('pink', matches ? '✓' : complete ? '✗' : '…', matches ? 'root recomputed in your browser' : 'root check'),
);

document.getElementById('tlog-head').replaceChildren(
  h('div', { class: `source-card${matches ? '' : ' local'}` },
    h('span', { class: 'pillar-icon' }, icon(matches ? 'tree' : 'alert')),
    h('div', {},
      h('strong', {}, matches ? 'Your browser recomputed the Merkle root from every leaf: it matches the signed head.' : complete ? 'Root mismatch!' : 'Showing the first page of entries.'),
      h('span', { class: 'mono' }, `size ${head.tree_size} · root ${head.root_hash}`),
      h('span', { class: 'mono' }, `log key ${head.log_public_key}`))),
);

document.getElementById('tlog-entries').replaceChildren(...entries.map((e) => {
  const p = JSON.parse(e.payload);
  return h('article', { class: 'entry' },
    h('span', { class: 'serial' }, `#${e.index}`),
    h('div', { class: 'entry-main' },
      h('strong', {}, `@${p.username}`),
      h('span', { class: 'mono' }, `x25519 ${p.box_public.slice(0, 22)}… · ed25519 ${p.sign_public.slice(0, 22)}…`)),
    h('span', { class: 'when' }, p.logged_at),
    h('span', { class: 'mono leaf' }, e.leaf_hash.slice(0, 16)));
}));
