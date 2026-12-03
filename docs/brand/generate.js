// Generates the README artwork: `node docs/brand/generate.js docs/brand`.
// Everything is composed on an 8px grid with one accent colour. No randomness.
const fs = require('fs');
const out = process.argv[2] || __dirname;

const BG = '#0b0f17', PANEL = '#111722', LINE = '#232c3b', LINE2 = '#2f3a4d';
const TXT = '#e8edf5', MUTED = '#8a96a8', DIM = '#5c687a', ACC = '#4fd1c5', ACC2 = '#7cc4ff';
const SANS = `font-family="Inter, 'Segoe UI', -apple-system, Helvetica, Arial, sans-serif"`;
const MONO = `font-family="'JetBrains Mono', 'SF Mono', Menlo, Consolas, monospace"`;

const frame = (W, H, r = 16) => `<clipPath id="f"><rect width="${W}" height="${H}" rx="${r}"/></clipPath>`;
const text = (x, y, s, size, fill = TXT, extra = '') => `<text x="${x}" y="${y}" ${SANS} font-size="${size}" fill="${fill}" ${extra}>${s}</text>`;
const mono = (x, y, s, size, fill = MUTED, extra = '') => `<text x="${x}" y="${y}" ${MONO} font-size="${size}" fill="${fill}" ${extra}>${s}</text>`;
const dotgrid = (W, H, step = 32, r = 0.9, o = 0.35) => {
  let s = '';
  for (let x = step; x < W; x += step) for (let y = step; y < H; y += step) s += `<circle cx="${x}" cy="${y}" r="${r}"/>`;
  return `<g fill="${LINE2}" opacity="${o}">${s}</g>`;
};
const box = (x, y, w, h, title, sub = [], accent = false) =>
  `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="8" fill="${PANEL}" stroke="${accent ? ACC : LINE2}" stroke-width="${accent ? 1.5 : 1}"/>` +
  text(x + 16, y + 28, title, 15, TXT, 'font-weight="600"') +
  sub.map((t, i) => mono(x + 16, y + 50 + i * 18, t, 12)).join('');
const arrow = (x1, y1, x2, y2, color = ACC2, dash = false) =>
  `<path d="M${x1} ${y1}L${x2} ${y2}" stroke="${color}" stroke-width="1.5" fill="none" ${dash ? 'stroke-dasharray="4 4"' : ''} marker-end="url(#m)"/>`;
const marker = (color = ACC2) => `<marker id="m" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0L8 4 0 8z" fill="${color}"/></marker>`;

// Wordmark: three bars like a signal meter settling into a lock shackle. Fixed geometry.
const mark = (x, y, s = 1) => `<g transform="translate(${x} ${y}) scale(${s})">
<rect width="48" height="48" rx="12" fill="${ACC}"/>
<rect x="11" y="22" width="5" height="15" rx="1.5" fill="${BG}"/>
<rect x="21.5" y="14" width="5" height="23" rx="1.5" fill="${BG}"/>
<rect x="32" y="18" width="5" height="19" rx="1.5" fill="${BG}"/>
</g>`;

/* ------------------------------------------------------------------ hero */
{
  const W = 1600, H = 520;
  // Right side: a Merkle tree of 8 leaves. The audited path from one leaf to the root
  // is lit; everything else is quiet. This is the transparency log, drawn literally.
  const ox = 1010, oy = 96;
  const leaves = Array.from({ length: 8 }, (_, i) => [ox + i * 64, oy + 300]);
  const l1 = Array.from({ length: 4 }, (_, i) => [ox + 32 + i * 128, oy + 200]);
  const l2 = Array.from({ length: 2 }, (_, i) => [ox + 96 + i * 256, oy + 100]);
  const root = [ox + 224, oy];
  const lit = new Set(['leaf5', 'l1-2', 'l2-1', 'root', 'leaf4', 'l1-3', 'l2-0']); // proof path for leaf 5 plus siblings
  const edges = [];
  leaves.forEach((p, i) => edges.push([p, l1[i >> 1], lit.has(`leaf${i}`) && lit.has(`l1-${i >> 1}`)]));
  l1.forEach((p, i) => edges.push([p, l2[i >> 1], lit.has(`l1-${i}`) && lit.has(`l2-${i >> 1}`)]));
  l2.forEach((p, i) => edges.push([p, root, lit.has(`l2-${i}`)]));
  let tree = edges.map(([a, b, on]) => `<path d="M${a[0]} ${a[1]}L${b[0]} ${b[1]}" stroke="${on ? ACC : LINE2}" stroke-width="${on ? 1.75 : 1}"/>`).join('');
  const node = (p, on, r, label) => `<circle cx="${p[0]}" cy="${p[1]}" r="${r}" fill="${on ? ACC : PANEL}" stroke="${on ? ACC : LINE2}" stroke-width="1.25"/>` + (label ? mono(p[0], p[1] + 22, label, 10.5, on ? ACC : DIM, 'text-anchor="middle"') : '');
  tree += leaves.map((p, i) => node(p, i === 5, 5, i === 5 ? 'your key' : '')).join('');
  tree += l1.map((p, i) => node(p, lit.has(`l1-${i}`), 5)).join('');
  tree += l2.map((p, i) => node(p, lit.has(`l2-${i}`), 5)).join('');
  tree += node(root, true, 7, '') + mono(root[0], root[1] - 18, 'signed tree head', 11, ACC, 'text-anchor="middle"');
  // Siblings used in the proof get a hollow ring.
  tree += [leaves[4], l1[3], l2[0]].map((p) => `<circle cx="${p[0]}" cy="${p[1]}" r="9" fill="none" stroke="${ACC}" stroke-width="1" opacity="0.6"/>`).join('');
  tree += mono(ox + 224, oy + 348, 'inclusion proof: 3 hashes, checked in your browser', 11.5, MUTED, 'text-anchor="middle"');

  const s = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="AMS. Privacy you can verify.">
<defs>${frame(W, H, 20)}</defs>
<g clip-path="url(#f)">
<rect width="${W}" height="${H}" fill="${BG}"/>
${dotgrid(W, H)}
<line x1="920" y1="72" x2="920" y2="${H - 72}" stroke="${LINE}"/>
${mark(96, 96, 1.25)}
${text(176, 139, 'AMS', 40, TXT, 'font-weight="700" letter-spacing="-0.5"')}
${text(96, 264, 'Privacy you can verify.', 60, TXT, 'font-weight="600" letter-spacing="-1.2"')}
${text(96, 318, 'Self-hosted, end-to-end encrypted messaging on hybrid post-quantum MLS,', 21, MUTED)}
${text(96, 348, 'with sealed sender and a public, witnessed log of every key.', 21, MUTED)}
<g ${MONO} font-size="13" fill="${DIM}">
<text x="96" y="412">Rust · WebAssembly · OpenMLS</text>
<text x="400" y="412">ML-KEM-768 + X25519</text>
<text x="640" y="412">RFC 9162 · RFC 9420</text>
</g>
<rect x="96" y="380" width="40" height="2" fill="${ACC}"/>
${tree}
</g></svg>`;
  fs.writeFileSync(`${out}/hero.svg`, s);
}

/* ------------------------------------------------------------------ feature cards */
// Each glyph is a 48x48 literal drawing of the concept, not an icon-font metaphor.
const glyphs = {
  // Two key halves joined: classical + post-quantum.
  pq: `<rect x="4" y="18" width="18" height="12" rx="3" fill="none" stroke="${ACC}" stroke-width="2"/><rect x="26" y="18" width="18" height="12" rx="3" fill="none" stroke="${ACC2}" stroke-width="2"/><path d="M22 24h4" stroke="${TXT}" stroke-width="2"/><path d="M8 30v6M14 30v4" stroke="${ACC}" stroke-width="2" stroke-linecap="round"/><path d="M34 30v6M40 30v4" stroke="${ACC2}" stroke-width="2" stroke-linecap="round"/>`,
  // A row in a table with the sender column struck out.
  sealed: `<rect x="4" y="12" width="40" height="24" rx="3" fill="none" stroke="${LINE2}" stroke-width="1.5"/><path d="M18 12v24M31 12v24" stroke="${LINE2}" stroke-width="1.5"/><path d="M8 20l6 8M14 20l-6 8" stroke="${ACC}" stroke-width="2" stroke-linecap="round"/><rect x="21" y="22" width="7" height="4" rx="1" fill="${MUTED}"/><rect x="34" y="22" width="7" height="4" rx="1" fill="${MUTED}"/>`,
  // A small Merkle tree with a cosignature tick on the root.
  log: `<path d="M24 12L14 24M24 12l10 12M14 24l-5 10M14 24l5 10M34 24l-5 10M34 24l5 10" stroke="${LINE2}" stroke-width="1.5"/><circle cx="24" cy="12" r="4" fill="${ACC}"/><circle cx="14" cy="24" r="3" fill="${PANEL}" stroke="${ACC2}" stroke-width="1.5"/><circle cx="34" cy="24" r="3" fill="${PANEL}" stroke="${ACC2}" stroke-width="1.5"/><g fill="${PANEL}" stroke="${LINE2}" stroke-width="1.5"><circle cx="9" cy="34" r="3"/><circle cx="19" cy="34" r="3"/><circle cx="29" cy="34" r="3"/><circle cx="39" cy="34" r="3"/></g><path d="M31 8l3 3 5-6" fill="none" stroke="${ACC}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>`,
  // Three device squares; one crossed out of the group bracket.
  devices: `<path d="M6 10v28M6 10h4M6 38h4" stroke="${LINE2}" stroke-width="1.5" fill="none"/><rect x="14" y="14" width="9" height="9" rx="2" fill="${ACC}"/><rect x="27" y="14" width="9" height="9" rx="2" fill="${ACC}"/><rect x="14" y="27" width="9" height="9" rx="2" fill="none" stroke="${MUTED}" stroke-width="1.5"/><path d="M15 28l7 7M22 28l-7 7" stroke="${MUTED}" stroke-width="1.5"/><path d="M42 10v28M42 10h-4M42 38h-4" stroke="${LINE2}" stroke-width="1.5" fill="none"/>`,
  // A ledger strip of numbered batches with a signature seal.
  entropy: `<g fill="none" stroke="${LINE2}" stroke-width="1.5"><rect x="4" y="18" width="10" height="12" rx="2"/><rect x="18" y="18" width="10" height="12" rx="2"/><rect x="32" y="18" width="10" height="12" rx="2"/></g><path d="M7 24h4M21 24h4M35 24h4" stroke="${MUTED}" stroke-width="1.5"/><circle cx="37" cy="14" r="6" fill="${BG}" stroke="${ACC}" stroke-width="2"/><path d="M34.5 14l2 2 3.5-4" fill="none" stroke="${ACC}" stroke-width="1.75" stroke-linecap="round"/><path d="M4 36h38" stroke="${LINE2}" stroke-width="1.5" stroke-dasharray="2 3"/>`,
  // Three concentric hops: a circuit.
  tor: `<circle cx="24" cy="24" r="16" fill="none" stroke="${LINE2}" stroke-width="1.5"/><circle cx="24" cy="24" r="9" fill="none" stroke="${LINE2}" stroke-width="1.5"/><circle cx="24" cy="24" r="3" fill="${ACC}"/><circle cx="40" cy="24" r="2.5" fill="${ACC2}"/><circle cx="33" cy="24" r="2.5" fill="${ACC2}"/><path d="M8 24h5" stroke="${ACC2}" stroke-width="2" stroke-linecap="round"/>`,
};
function card(file, title, lines, glyph, meta) {
  const W = 420, H = 224;
  const s = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="${title}">
<defs>${frame(W, H, 12)}</defs>
<g clip-path="url(#f)">
<rect width="${W}" height="${H}" fill="${PANEL}"/>
<rect x="0.5" y="0.5" width="${W - 1}" height="${H - 1}" rx="12" fill="none" stroke="${LINE2}"/>
<g transform="translate(24 24)">${glyph}</g>
${mono(W - 24, 44, meta, 11, DIM, 'text-anchor="end"')}
${text(24, 108, title, 20, TXT, 'font-weight="600" letter-spacing="-0.2"')}
${lines.map((l, i) => text(24, 138 + i * 22, l, 14.5, MUTED)).join('')}
<rect x="24" y="${H - 28}" width="24" height="2" fill="${ACC}"/>
</g></svg>`;
  fs.writeFileSync(`${out}/${file}`, s);
}
card('card-pq.svg', 'Hybrid post-quantum MLS', ['RFC 9420 groups on ML-KEM-768 + X25519,', 'via OpenMLS compiled to WebAssembly.', 'A fresh key for every message.'], glyphs.pq, 'core/ · mls.js');
card('card-sealed.svg', 'Sealed sender', ['Messages are posted with no session.', 'The stored row has no sender column to fill.', 'Membership is proved with a per-epoch tag.'], glyphs.sealed, 'POST /sealed');
card('card-log.svg', 'Key transparency, witnessed', ['Every key and device binding in an RFC 9162', 'Merkle log. The browser checks the proofs', 'and requires a quorum of witnesses.'], glyphs.log, '/transparency');
card('card-devices.svg', 'Devices you can revoke', ['Each browser is a device with its own key,', 'bound to your account in the log. Revoking', 'one commits its leaf out of every group.'], glyphs.devices, 'device ledger');
card('card-entropy.svg', 'Entropy with a receipt', ['Signed atmospheric noise in a public ledger,', 'verified in your browser. Provider failover;', 'unsigned bytes never enter the ledger.'], glyphs.entropy, '/ledger');
card('card-tor.svg', 'Tor built in', ['One compose profile publishes the stack', 'as an onion service, with Onion-Location', 'on the clear web.'], glyphs.tor, '--profile tor');

/* ------------------------------------------------------------------ architecture */
{
  const W = 1200, H = 500;
  const s = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="AMS architecture">
<defs>${marker()}${frame(W, H)}</defs>
<g clip-path="url(#f)">
<rect width="${W}" height="${H}" fill="${BG}"/>
${dotgrid(W, H)}
${mono(48, 48, 'BROWSER', 11.5, ACC, 'letter-spacing="2"')}${mono(136, 48, 'holds every key', 11.5, DIM)}
${mono(448, 48, 'SERVER', 11.5, ACC2, 'letter-spacing="2"')}${mono(524, 48, 'stores and orders ciphertext', 11.5, DIM)}
${mono(912, 48, 'OUTSIDE', 11.5, MUTED, 'letter-spacing="2"')}
<line x1="416" y1="64" x2="416" y2="${H - 48}" stroke="${LINE}"/>
<line x1="880" y1="64" x2="880" y2="${H - 48}" stroke="${LINE}"/>

${box(48, 72, 320, 80, 'ams-core · Rust → wasm', ['OpenMLS 0.9, hybrid PQ ciphersuite', 'vodozemac ratchets, held in reserve'], true)}
${box(48, 168, 320, 80, 'mls.js · crypto.js', ['devices, key packages, Welcomes', 'sealed sender, v3 envelopes, Argon2id'])}
${box(48, 264, 320, 80, 'transparency.js', ['inclusion and consistency proofs', 'witness pinning, majority quorum'])}
${box(48, 360, 320, 62, 'app.js · no build step', ['SRI on every script, strict CSP'])}

${box(448, 72, 192, 62, 'Caddy', ['TLS, static files, proxy'])}
${box(656, 72, 192, 62, 'ReactPHP', ['SSE on one Redis subscription'])}
${box(448, 168, 400, 98, 'PHP application', ['MLS delivery: commit ordering, Welcomes, device ledger', 'transparency log, entropy ledger, zero-knowledge accounts', 'PHP 8.2 to 8.4, no framework'])}
${box(448, 298, 192, 62, 'MariaDB', ['ciphertext, sealed Welcomes'])}
${box(656, 298, 192, 62, 'Redis', ['streams, rate limits, health'])}
${box(448, 376, 400, 46, 'Docker Compose', ['one command; optional tor profile'])}

${box(912, 72, 240, 62, 'random.org · ANU', ['signed noise, failover'])}
${box(912, 168, 240, 62, 'Witnesses', ['cosign and cross-check heads'])}
${box(912, 264, 240, 62, 'Tor network', ['v3 onion service'])}

${arrow(368, 208, 448, 110)}
${mono(376, 172, 'ciphertext, commits, Welcomes', 11, ACC2)}
${arrow(640, 103, 656, 103)}
${arrow(544, 134, 544, 168)}${arrow(752, 134, 752, 168)}
${arrow(544, 266, 544, 298)}${arrow(752, 266, 752, 298)}
${arrow(912, 103, 848, 103, MUTED, true)}
${arrow(912, 199, 848, 199, MUTED, true)}
${arrow(912, 295, 848, 295, MUTED, true)}
${mono(48, H - 32, 'The server never holds a key that decrypts a message.', 12.5, MUTED)}
</g></svg>`;
  fs.writeFileSync(`${out}/architecture.svg`, s);
}

/* ------------------------------------------------------------------ sealed sender */
{
  const W = 1200, H = 400;
  const A = 180, S = 600, B = 1020;
  const lane = (x, label) => `<line x1="${x}" y1="88" x2="${x}" y2="${H - 56}" stroke="${LINE2}"/><rect x="${x - 88}" y="48" width="176" height="40" rx="8" fill="${PANEL}" stroke="${LINE2}"/>${text(x, 73, label, 14.5, TXT, 'text-anchor="middle" font-weight="600"')}`;
  const msg = (x1, x2, y, label, color = ACC2, dash = false) => arrow(x1, y, x2, y, color, dash) + mono((x1 + x2) / 2, y - 10, label, 12.5, TXT, 'text-anchor="middle"');
  const note = (x, y, lines, anchor = 'middle') => lines.map((l, i) => mono(x, y + i * 16, l, 11.5, MUTED, `text-anchor="${anchor}"`)).join('');
  const s = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="Sending a sealed message in an MLS conversation">
<defs>${marker()}${frame(W, H)}</defs>
<g clip-path="url(#f)">
<rect width="${W}" height="${H}" fill="${BG}"/>
${dotgrid(W, H)}
${lane(A, "Alice's browser")}${lane(S, 'AMS server')}${lane(B, "Bob's browser")}
<rect x="${A - 4}" y="112" width="8" height="40" fill="${PANEL}" stroke="${LINE2}"/>
${note(A + 16, 126, ['encrypt with the group ratchet (one key per message)', 'tag = HMAC(delivery key for this epoch, ciphertext)'], 'start')}
${msg(A + 4, S - 4, 184, 'POST /sealed · ciphertext + tag · no session', ACC)}
<rect x="${S - 4}" y="188" width="8" height="48" fill="${PANEL}" stroke="${LINE2}"/>
${note(S + 16, 208, ['tag checks out for this epoch', 'row stored with sender = NULL, device = NULL'], 'start')}
${msg(S + 4, B - 4, 262, 'message event over SSE')}
<rect x="${B - 4}" y="266" width="8" height="40" fill="${PANEL}" stroke="${LINE2}"/>
${note(B - 16, 282, ['decrypt; the MLS credential names the author', 'leaf checked against the transparency log'], 'end')}
${msg(B - 4, S + 4, 330, 'audit: inclusion proof for that device binding', MUTED, true)}
${mono(S, H - 24, 'No delivery key, no post. A removed member loses the key at the next commit.', 11.5, DIM, 'text-anchor="middle"')}
</g></svg>`;
  fs.writeFileSync(`${out}/sealed-sender.svg`, s);
}

/* ------------------------------------------------------------------ divider: a single rule */
fs.writeFileSync(`${out}/divider.svg`, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 16" width="1200" height="16" role="presentation"><rect y="7" width="1200" height="1" fill="${LINE2}"/><rect y="6" width="48" height="3" fill="${ACC}"/></svg>`);

console.log(fs.readdirSync(out).filter((f) => f.endsWith('.svg')).map((f) => `${f} ${fs.statSync(`${out}/${f}`).size}`).join('\n'));
