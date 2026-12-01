// Public entropy ledger: fetch every signed batch and verify random.org's signatures in the browser.
import { mountAllNoise } from './noise.js';
import { verifyRandomOrg } from './crypto.js';
import { h, icon, number } from './dom.js';

mountAllNoise();

const stat = (cls, value, label) => h('div', { class: `stat ${cls}` }, h('b', {}, value), h('span', {}, label));
const res = await fetch('/api/ledger');
const { summary, batches } = await res.json();

document.getElementById('ledger-stats').replaceChildren(
  stat('teal', number(summary.batches), 'signed batches'),
  stat('indigo', number(summary.keys_seeded), 'keys seeded by noise'),
  stat('pink', number(summary.missing_serials), summary.missing_serials === 0 ? 'gaps in serial numbers' : 'serials used outside AMS'),
);

const list = document.getElementById('batches');
if (!batches.length) {
  list.replaceChildren(h('p', { class: 'muted center' }, 'No batches yet. Configure RANDOMORG_API_KEY to start seeding keys with signed noise.'));
} else {
  list.replaceChildren(...batches.map((b) => {
    const random = JSON.parse(b.random);
    const status = h('span', { class: 'verify pending' }, icon('lock'), 'verifying…');
    const grid = h('div', { class: 'chunk-grid', title: 'Each square is a 32-byte key seed. Filled squares were consumed by conversation keys.' },
      ...Array.from({ length: b.chunks }, (_, i) => h('i', { class: b.used_chunks.includes(i) ? 'used' : '' })));
    const card = h('article', { class: 'batch', id: `batch-${b.serial}` },
      h('header', {},
        h('span', { class: 'serial' }, `#${b.serial}`),
        h('span', { class: 'when' }, b.completion_time),
        status),
      h('div', { class: 'batch-body' },
        grid,
        h('dl', { class: 'kv' },
          h('dt', {}, 'Bytes'), h('dd', {}, `${number(b.bytes)} (${b.chunks} seeds, ${b.used_chunks.length} used)`),
          h('dt', {}, 'Commitment'), h('dd', {}, JSON.stringify(random.userData)),
          h('dt', {}, 'License'), h('dd', {}, random.license?.type ?? '—'),
          h('dt', {}, 'Signature'), h('dd', { class: 'mono' }, `${b.signature.slice(0, 44)}…`))),
      h('details', {}, h('summary', {}, 'Signed JSON'), h('pre', {}, JSON.stringify(random, null, 2))));
    verifyRandomOrg(b.random, b.signature).then((ok) => {
      status.className = `verify ${ok ? 'ok' : 'bad'}`;
      status.replaceChildren(icon(ok ? 'shield' : 'alert'), ok ? 'signature valid' : 'SIGNATURE INVALID');
    });
    return card;
  }));
  if (location.hash) document.querySelector(location.hash)?.scrollIntoView({ block: 'center' });
}
