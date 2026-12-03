// Generates the README artwork: `node docs/brand/generate.js docs/brand`. Deterministic: same output every run.
const fs = require('fs');
const out = process.argv[2];
let seed = 0x9e3779b9;
const rnd = () => { seed ^= seed << 13; seed >>>= 0; seed ^= seed >>> 17; seed ^= seed << 5; seed >>>= 0; return seed / 4294967296; };
const BG = '#070b14', PANEL = '#0c1322', LINE = '#1b2a44', TXT = '#e6edf7', MUTED = '#8b9bb4', CYAN = '#5eead4', BLUE = '#60a5fa', TEAL = '#2dd4bf';
const FONT = `font-family="ui-sans-serif, -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"`;
const MONO = `font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"`;

// Atmospheric noise: a smoothed random walk drawn as a polyline.
function noise(x0, x1, y, amp, step, smooth = 3) {
  const pts = [];
  let v = 0;
  for (let x = x0; x <= x1; x += step) { v = v * 0.6 + (rnd() - 0.5) * 2; pts.push(v); }
  for (let s = 0; s < smooth; s++) for (let i = 1; i < pts.length - 1; i++) pts[i] = (pts[i - 1] + pts[i] + pts[i + 1]) / 3;
  const max = Math.max(...pts.map(Math.abs)) || 1;
  return pts.map((p, i) => `${(x0 + i * step).toFixed(1)},${(y + (p / max) * amp).toFixed(1)}`).join(' ');
}
function dots(w, h, n, r = 0.9, o = 0.25) {
  let s = '';
  for (let i = 0; i < n; i++) s += `<circle cx="${(rnd() * w).toFixed(1)}" cy="${(rnd() * h).toFixed(1)}" r="${(r * (0.4 + rnd())).toFixed(2)}" fill="${CYAN}" opacity="${(o * rnd()).toFixed(2)}"/>`;
  return s;
}
const grid = (w, h, g = 40) => `<path d="${Array.from({ length: Math.ceil(w / g) }, (_, i) => `M${i * g} 0V${h}`).join('')}${Array.from({ length: Math.ceil(h / g) }, (_, i) => `M0 ${i * g}H${w}`).join('')}" stroke="${LINE}" stroke-width="0.5" opacity="0.35"/>`;

// ---------------------------------------------------------------- hero
{
  const W = 1600, H = 560;
  let s = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="AMS. Privacy you can verify.">
<defs>
  <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#0a1020"/><stop offset="1" stop-color="${BG}"/></linearGradient>
  <linearGradient id="wave" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="${CYAN}" stop-opacity="0"/><stop offset=".2" stop-color="${CYAN}"/><stop offset=".8" stop-color="${BLUE}"/><stop offset="1" stop-color="${BLUE}" stop-opacity="0"/></linearGradient>
  <linearGradient id="accent" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="${CYAN}"/><stop offset="1" stop-color="${BLUE}"/></linearGradient>
  <radialGradient id="glow" cx="0.78" cy="0.5" r="0.5"><stop offset="0" stop-color="${TEAL}" stop-opacity="0.18"/><stop offset="1" stop-color="${TEAL}" stop-opacity="0"/></radialGradient>
  <clipPath id="clip"><rect width="${W}" height="${H}" rx="24"/></clipPath>
</defs>
<g clip-path="url(#clip)">
<rect width="${W}" height="${H}" fill="url(#bg)"/>
${grid(W, H, 40)}
<rect width="${W}" height="${H}" fill="url(#glow)"/>
${dots(W, H, 260)}
`;
  // Layered noise bands on the right: raw static narrowing into a clean signal.
  for (let i = 0; i < 7; i++) {
    const y = 120 + i * 55, amp = 34 - i * 3;
    s += `<polyline points="${noise(880, 1560, y, amp, 4, 1 + i)}" fill="none" stroke="url(#wave)" stroke-width="${(1.1 + i * 0.15).toFixed(2)}" opacity="${(0.25 + i * 0.09).toFixed(2)}" stroke-linejoin="round"/>`;
  }
  // The signal resolves into a lock glyph: a ring with a key bit.
  s += `<g transform="translate(1340 282)">
  <circle r="86" fill="none" stroke="${LINE}" stroke-width="1"/>
  <circle r="62" fill="${PANEL}" stroke="url(#accent)" stroke-width="2.5"/>
  <path d="M-22 4v-14a22 22 0 0 1 44 0v14" fill="none" stroke="${CYAN}" stroke-width="5" stroke-linecap="round"/>
  <rect x="-30" y="4" width="60" height="40" rx="9" fill="url(#accent)"/>
  <circle cy="22" r="5.5" fill="${BG}"/>
  <path d="M-150 0h58M92 0h58" stroke="${CYAN}" stroke-width="1.5" stroke-dasharray="2 6" opacity="0.7"/>
</g>`;
  // Left: wordmark and tagline.
  s += `<rect x="96" y="150" width="68" height="68" rx="18" fill="url(#accent)"/>
<path transform="translate(96 150) scale(1.0625)" d="M11 35c3.2-9 5.8-9 8 0s4.6 9 7.6-3.5S32.2 14 35 31s5 11 7.6 1.5 4.6-8 6.4-1.5 2.6 5 4 2" fill="none" stroke="${BG}" stroke-width="4.4" stroke-linecap="round" stroke-linejoin="round"/>
<text x="184" y="206" ${FONT} font-size="64" font-weight="700" fill="${TXT}" letter-spacing="-1">AMS</text>
<text x="96" y="300" ${FONT} font-size="54" font-weight="600" fill="${TXT}" letter-spacing="-0.5">Privacy you can verify.</text>
<text x="96" y="352" ${FONT} font-size="22" fill="${MUTED}">Self-hosted encrypted messaging. Hybrid post-quantum MLS, sealed sender,</text>
<text x="96" y="384" ${FONT} font-size="22" fill="${MUTED}">a public log for every key and every byte of randomness behind it.</text>
<g ${MONO} font-size="14" fill="${CYAN}" opacity="0.9">
  <text x="96" y="446">rust · webassembly · openmls · ml-kem-768 + x25519 · rfc 9162 · php · tor</text>
</g>
<line x1="96" y1="412" x2="520" y2="412" stroke="url(#accent)" stroke-width="2"/>
</g></svg>`;
  fs.writeFileSync(`${out}/hero.svg`, s);
}

// ---------------------------------------------------------------- feature cards
function card(file, title, lines, glyph) {
  const W = 420, H = 230;
  let s = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="${title}">
<defs><linearGradient id="a" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="${CYAN}"/><stop offset="1" stop-color="${BLUE}"/></linearGradient>
<clipPath id="c"><rect width="${W}" height="${H}" rx="16"/></clipPath></defs>
<g clip-path="url(#c)"><rect width="${W}" height="${H}" fill="${PANEL}"/>
${grid(W, H, 30)}${dots(W, H, 40, 0.8, 0.2)}
<rect x="0.5" y="0.5" width="${W - 1}" height="${H - 1}" rx="16" fill="none" stroke="${LINE}"/>
<rect x="0" y="0" width="${W}" height="3" fill="url(#a)"/>
<g transform="translate(28 30)">${glyph}</g>
<text x="28" y="124" ${FONT} font-size="21" font-weight="700" fill="${TXT}">${title}</text>`;
  lines.forEach((l, i) => { s += `<text x="28" y="${152 + i * 22}" ${FONT} font-size="14.5" fill="${MUTED}">${l}</text>`; });
  s += `</g></svg>`;
  fs.writeFileSync(`${out}/${file}`, s);
}
const G = {
  pq: `<rect width="56" height="56" rx="14" fill="${BG}" stroke="${LINE}"/><path d="M16 36l12-20 12 20z" fill="none" stroke="${CYAN}" stroke-width="2.2" stroke-linejoin="round"/><path d="M22 36l6-10 6 10" fill="none" stroke="${BLUE}" stroke-width="2.2" stroke-linejoin="round"/><circle cx="28" cy="16" r="2.5" fill="${CYAN}"/>`,
  sealed: `<rect width="56" height="56" rx="14" fill="${BG}" stroke="${LINE}"/><rect x="14" y="18" width="28" height="22" rx="4" fill="none" stroke="${CYAN}" stroke-width="2.2"/><path d="M14 22l14 10 14-10" fill="none" stroke="${BLUE}" stroke-width="2.2"/><circle cx="40" cy="18" r="6" fill="${PANEL}" stroke="${CYAN}" stroke-width="2"/><path d="M37.5 18h5" stroke="${CYAN}" stroke-width="2"/>`,
  log: `<rect width="56" height="56" rx="14" fill="${BG}" stroke="${LINE}"/><circle cx="28" cy="15" r="3.5" fill="${CYAN}"/><circle cx="18" cy="29" r="3.5" fill="${BLUE}"/><circle cx="38" cy="29" r="3.5" fill="${BLUE}"/><circle cx="13" cy="43" r="3" fill="${MUTED}"/><circle cx="23" cy="43" r="3" fill="${MUTED}"/><circle cx="33" cy="43" r="3" fill="${MUTED}"/><circle cx="43" cy="43" r="3" fill="${MUTED}"/><path d="M28 18l-10 8M28 18l10 8M18 32l-5 8M18 32l5 8M38 32l-5 8M38 32l5 8" stroke="${LINE}" stroke-width="1.8"/>`,
  devices: `<rect width="56" height="56" rx="14" fill="${BG}" stroke="${LINE}"/><rect x="12" y="15" width="24" height="18" rx="3" fill="none" stroke="${CYAN}" stroke-width="2.2"/><rect x="32" y="24" width="12" height="18" rx="3" fill="${PANEL}" stroke="${BLUE}" stroke-width="2.2"/><path d="M16 39h12" stroke="${CYAN}" stroke-width="2.2" stroke-linecap="round"/><path d="M40 13l5 5-5 5" fill="none" stroke="${TEAL}" stroke-width="2"/>`,
  entropy: `<rect width="56" height="56" rx="14" fill="${BG}" stroke="${LINE}"/><polyline points="${noise(10, 46, 28, 10, 2, 1)}" fill="none" stroke="${CYAN}" stroke-width="2" stroke-linejoin="round"/><path d="M38 42l3 3 6-7" fill="none" stroke="${TEAL}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>`,
  tor: `<rect width="56" height="56" rx="14" fill="${BG}" stroke="${LINE}"/><circle cx="28" cy="28" r="15" fill="none" stroke="${CYAN}" stroke-width="2.2"/><circle cx="28" cy="28" r="9" fill="none" stroke="${BLUE}" stroke-width="2.2"/><circle cx="28" cy="28" r="3" fill="${TEAL}"/>`,
};
card('card-pq.svg', 'Hybrid post-quantum MLS', ['RFC 9420 groups on ML-KEM-768 + X25519 (X-Wing),', 'via OpenMLS compiled to WebAssembly.', 'A fresh key for every message.'], G.pq);
card('card-sealed.svg', 'Sealed sender', ['Messages are posted with no session. The stored', 'row names the group, never the author.', 'Membership is proved with a per-epoch tag.'], G.sealed);
card('card-log.svg', 'Key transparency, witnessed', ['Every key and device binding in an RFC 9162', 'Merkle log. Your browser checks the proofs and', 'needs a quorum of independent witnesses.'], G.log);
card('card-devices.svg', 'Devices you can revoke', ['Each browser is a device with its own signature', 'key, bound to your account in the log. Revoking', 'one removes its leaf from every group.'], G.devices);
card('card-entropy.svg', 'Entropy with a receipt', ['Signed atmospheric noise in a public ledger,', 'verified in your browser. Provider failover with', 'health tracking; unsigned bytes never ledgered.'], G.entropy);
card('card-tor.svg', 'Tor built in', ['One compose profile publishes the stack as an', 'onion service. Onion-Location on the clear web,', 'and the client shows which origin it is on.'], G.tor);

// ---------------------------------------------------------------- architecture
{
  const W = 1200, H = 520;
  const box = (x, y, w, h, title, sub, accent = false) => `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="12" fill="${PANEL}" stroke="${accent ? CYAN : LINE}" stroke-width="${accent ? 1.5 : 1}"/>
<text x="${x + w / 2}" y="${y + 30}" text-anchor="middle" ${FONT} font-size="16" font-weight="700" fill="${TXT}">${title}</text>` +
    sub.map((t, i) => `<text x="${x + w / 2}" y="${y + 52 + i * 18}" text-anchor="middle" ${MONO} font-size="12" fill="${MUTED}">${t}</text>`).join('');
  const arrow = (x1, y1, x2, y2, label, dash = false) => `<path d="M${x1} ${y1}L${x2} ${y2}" stroke="${BLUE}" stroke-width="1.6" ${dash ? 'stroke-dasharray="5 5"' : ''} marker-end="url(#m)"/>` +
    (label ? `<text x="${(x1 + x2) / 2}" y="${(y1 + y2) / 2 - 8}" text-anchor="middle" ${MONO} font-size="11.5" fill="${CYAN}">${label}</text>` : '');
  let s = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="AMS architecture">
<defs><marker id="m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse"><path d="M0 0L10 5 0 10z" fill="${BLUE}"/></marker>
<clipPath id="c"><rect width="${W}" height="${H}" rx="20"/></clipPath></defs>
<g clip-path="url(#c)"><rect width="${W}" height="${H}" fill="${BG}"/>${grid(W, H, 40)}${dots(W, H, 120, 0.8, 0.18)}
<rect x="40" y="40" width="330" height="440" rx="16" fill="none" stroke="${LINE}" stroke-dasharray="4 6"/>
<text x="60" y="70" ${FONT} font-size="13" font-weight="700" fill="${CYAN}" letter-spacing="2">BROWSER · HOLDS THE KEYS</text>
${box(60, 90, 290, 86, 'ams-core (Rust → wasm)', ['OpenMLS 0.9 · hybrid PQ suite', 'vodozemac ratchets (reserved)'], true)}
${box(60, 196, 290, 86, 'mls.js · crypto.js', ['devices, key packages, Welcomes', 'sealed sender · v3 envelopes · Argon2id'])}
${box(60, 302, 290, 86, 'transparency.js', ['RFC 9162 inclusion + consistency', 'witness pinning and quorum'])}
${box(60, 408, 290, 56, 'app.js', ['no build step · SRI · strict CSP'])}

<rect x="430" y="40" width="470" height="440" rx="16" fill="none" stroke="${LINE}" stroke-dasharray="4 6"/>
<text x="450" y="70" ${FONT} font-size="13" font-weight="700" fill="${BLUE}" letter-spacing="2">SERVER · SEES ONLY CIPHERTEXT</text>
${box(450, 90, 200, 70, 'Caddy', ['TLS · static · proxy'])}
${box(680, 90, 200, 70, 'ReactPHP realtime', ['SSE · one Redis subscription'])}
${box(450, 190, 430, 110, 'PHP application', ['MLS delivery: commit ordering, Welcomes, device ledger', 'transparency log · entropy ledger · zero-knowledge accounts', 'PHP 8.2 to 8.4 · no framework'])}
${box(450, 330, 200, 70, 'MariaDB', ['ciphertext · sealed Welcomes'])}
${box(680, 330, 200, 70, 'Redis', ['streams · rate limits · health'])}
${box(450, 420, 430, 44, 'Docker Compose', ['one command · optional tor profile'])}

<text x="960" y="70" ${FONT} font-size="13" font-weight="700" fill="${MUTED}" letter-spacing="2">OUTSIDE</text>
${box(960, 90, 200, 70, 'random.org · ANU', ['signed noise · failover'])}
${box(960, 190, 200, 70, 'Witnesses', ['cosign and cross-check heads'])}
${box(960, 290, 200, 70, 'Tor network', ['v3 onion service'])}

${arrow(350, 240, 450, 125, 'ciphertext · commits')}
${arrow(650, 125, 680, 125, '')}
${arrow(550, 160, 550, 190, '')}
${arrow(780, 160, 780, 190, '')}
${arrow(550, 300, 550, 330, '')}
${arrow(780, 300, 780, 330, '')}
${arrow(960, 125, 880, 210, '', true)}<text x='905' y='168' text-anchor='middle' ${MONO} font-size='11.5' fill='${CYAN}' transform='rotate(-48 905 168)'>signed batches</text>
${arrow(960, 225, 880, 255, '', true)}<text x='920' y='252' text-anchor='middle' ${MONO} font-size='11.5' fill='${CYAN}' transform='rotate(-18 920 252)'>cosignatures</text>
<path d='M960 325H920V24H550V90' fill='none' stroke='${BLUE}' stroke-width='1.6' stroke-dasharray='5 5' marker-end='url(#m)'/><text x='760' y='18' text-anchor='middle' ${MONO} font-size='11.5' fill='${CYAN}'>onion traffic</text>
<text x="1060" y="400" text-anchor="middle" ${FONT} font-size="12" fill="${MUTED}">The server never holds a key</text>
<text x="1060" y="418" text-anchor="middle" ${FONT} font-size="12" fill="${MUTED}">that decrypts a message.</text>
</g></svg>`;
  fs.writeFileSync(`${out}/architecture.svg`, s);
}

// ---------------------------------------------------------------- sealed sender flow
{
  const W = 1200, H = 360;
  const lane = (x, label) => `<line x1="${x}" y1="80" x2="${x}" y2="${H - 30}" stroke="${LINE}" stroke-width="1.2"/><rect x="${x - 90}" y="40" width="180" height="40" rx="10" fill="${PANEL}" stroke="${LINE}"/><text x="${x}" y="66" text-anchor="middle" ${FONT} font-size="15" font-weight="700" fill="${TXT}">${label}</text>`;
  const msg = (x1, x2, y, text, color = BLUE, dash = false) => `<path d="M${x1} ${y}L${x2} ${y}" stroke="${color}" stroke-width="1.6" ${dash ? 'stroke-dasharray="5 5"' : ''} marker-end="url(#m)"/><text x="${(x1 + x2) / 2}" y="${y - 9}" text-anchor="middle" ${MONO} font-size="12.5" fill="${TXT}">${text}</text>`;
  const note = (x, y, text) => `<text x="${x}" y="${y}" text-anchor="middle" ${FONT} font-size="12" fill="${MUTED}">${text}</text>`;
  const A = 200, S = 600, B = 1000;
  let s = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="Sending a sealed message in an MLS conversation">
<defs><marker id="m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse"><path d="M0 0L10 5 0 10z" fill="${BLUE}"/></marker>
<clipPath id="c"><rect width="${W}" height="${H}" rx="20"/></clipPath></defs>
<g clip-path="url(#c)"><rect width="${W}" height="${H}" fill="${BG}"/>${grid(W, H, 40)}
${lane(A, "Alice's browser")}${lane(S, 'AMS server')}${lane(B, "Bob's browser")}
${note(A, 112, 'encrypt with the group ratchet · per-message key')}
${note(A, 130, 'tag = HMAC(epoch delivery key, ciphertext)')}
${msg(A + 10, S - 10, 170, 'POST /sealed · no session, no cookie', CYAN)}
${note(S, 196, 'tag valid for this epoch → store ciphertext with no sender, no device')}
${msg(S + 10, B - 10, 236, 'event over SSE', BLUE)}
${note(B, 262, 'decrypt · attribute from the MLS credential')}
${msg(B - 10, S + 10, 300, 'audit: is this leaf bound to that device in the log?', TEAL, true)}
<text x="${S}" y="${H - 8}" text-anchor="middle" ${MONO} font-size="11.5" fill="${MUTED}">An outsider cannot post (no delivery key). A removed member loses the key at the next commit.</text>
</g></svg>`;
  fs.writeFileSync(`${out}/sealed-sender.svg`, s);
}

// ---------------------------------------------------------------- section divider
{
  const W = 1200, H = 28;
  fs.writeFileSync(`${out}/divider.svg`, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="presentation"><defs><linearGradient id="w" x1="0" x2="1"><stop offset="0" stop-color="${CYAN}" stop-opacity="0"/><stop offset=".5" stop-color="${CYAN}"/><stop offset="1" stop-color="${BLUE}" stop-opacity="0"/></linearGradient></defs><polyline points="${noise(0, W, H / 2, 9, 3, 2)}" fill="none" stroke="url(#w)" stroke-width="1.4" opacity="0.8"/></svg>`);
}
console.log(fs.readdirSync(out).map((f) => `${f} ${fs.statSync(`${out}/${f}`).size}`).join('\n'));
