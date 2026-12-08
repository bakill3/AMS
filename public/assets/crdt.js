// A plain-text sequence CRDT (RGA, Roh et al. 2011) for collaborative documents.
//
// Every character has an id [counter, site]: a Lamport counter and a random id for the
// editing session. An insert names the character it goes after; deletions leave
// tombstones. Replicas that apply the same set of operations, in any order consistent
// with causality, end with the same text. Operations travel inside MLS messages, and
// the server's message order is causal (nobody can reference a character before the
// message that created it was posted), so replicas replay them in that order. An
// operation whose anchor has not arrived yet is held until it does.
//
// Ops:
//   {t: 'i', id: [ctr, site], after: [ctr, site] | null, s: 'text'}
//       inserts s; character k gets id [ctr + k, site] and goes after character k - 1
//   {t: 'd', ids: [[ctr, site, n], ...]}
//       deletes n consecutive ids of one site starting at [ctr, site]

export const MAX_CHARS = 100_000;
// Ops held for an anchor that has not arrived. Honest ops arrive in causal order, so this
// only fills when a member sends ops that point at nothing.
const MAX_PENDING = 1_000;
const SITE = /^[0-9a-f]{12}$/;

const key = (ctr, site) => `${ctr}:${site}`;
// Total order on ids: a higher counter wins, then the higher site.
const newer = (a, b) => (a.ctr !== b.ctr ? a.ctr > b.ctr : a.site > b.site);

export class TextDoc {
  constructor(site) {
    if (!SITE.test(site)) throw new Error('bad site id');
    this.site = site;
    this.clock = 0;
    // Linked list in document order, starting at a sentinel head.
    this.head = { ctr: 0, site: '', ch: '', deleted: true, next: null };
    this.nodes = new Map();
    this.pending = [];
    this.length = 0;
  }

  get text() {
    let out = '';
    for (let n = this.head.next; n; n = n.next) if (!n.deleted) out += n.ch;
    return out;
  }

  /** Visible characters as nodes, in order (for mapping cursor positions). */
  visible() {
    const out = [];
    for (let n = this.head.next; n; n = n.next) if (!n.deleted) out.push(n);
    return out;
  }

  /** Apply a remote (or replayed) op. Returns true if the text changed. */
  apply(op) {
    if (!valid(op)) return false;
    const changed = this.#apply(op);
    if (changed === null) {
      if (this.pending.length < MAX_PENDING) this.pending.push(op);
      return false;
    }
    // Something new may unblock held ops.
    let text = changed;
    let progress = true;
    while (progress && this.pending.length) {
      progress = false;
      for (let i = 0; i < this.pending.length; i++) {
        const held = this.#apply(this.pending[i]);
        if (held !== null) { this.pending.splice(i, 1); i--; progress = true; text = held || text; }
      }
    }
    return text;
  }

  // Returns true/false when applied, null when its anchor is missing.
  #apply(op) {
    if (op.t === 'i') {
      const [ctr, site] = op.id;
      const chars = [...op.s];
      // A replay, or an insert that reuses ids already in the document (only a member
      // forging another session's ids can send one). Taking it would replace those
      // entries in `nodes` while the old characters stay in the list, where no delete
      // can reach them. Every replica applies ops in the server's order, so refusing
      // it leaves them all with the same text.
      for (let k = 0; k < chars.length; k++) if (this.nodes.has(key(ctr + k, site))) return false;
      let prev = op.after ? this.nodes.get(key(op.after[0], op.after[1])) : this.head;
      if (!prev) return null;
      // No size check here: whether an op is accepted must not depend on what else has
      // arrived, or replicas would diverge. Local edits are limited instead (insert()).
      for (let k = 0; k < chars.length; k++) {
        const node = { ctr: ctr + k, site, ch: chars[k], deleted: false, next: null };
        // Skip past concurrent inserts at the same spot that sort after this one.
        let at = prev;
        while (at.next && newer(at.next, node)) at = at.next;
        node.next = at.next;
        at.next = node;
        this.nodes.set(key(node.ctr, site), node);
        this.length++;
        prev = node;
      }
      this.clock = Math.max(this.clock, ctr + chars.length - 1);
      return true;
    }
    let changed = false;
    for (const [ctr, site, n] of op.ids) {
      for (let k = 0; k < n; k++) {
        const node = this.nodes.get(key(ctr + k, site));
        if (!node) return null;
      }
    }
    for (const [ctr, site, n] of op.ids) {
      for (let k = 0; k < n; k++) {
        const node = this.nodes.get(key(ctr + k, site));
        if (!node.deleted) { node.deleted = true; this.length--; changed = true; }
      }
    }
    return changed;
  }

  /** Local edit: insert `s` at visible index `index`. Returns the op (already applied). */
  insert(index, s) {
    if (!s) return null;
    if (this.length + [...s].length > MAX_CHARS) throw new Error('Documents are limited to ' + MAX_CHARS.toLocaleString() + ' characters.');
    const vis = this.visible();
    const after = index > 0 ? vis[index - 1] : null;
    const op = { t: 'i', id: [this.clock + 1, this.site], after: after ? [after.ctr, after.site] : null, s };
    this.apply(op);
    return op;
  }

  /** Local edit: delete `count` visible characters from `index`. Returns the op. */
  remove(index, count) {
    const doomed = this.visible().slice(index, index + count);
    if (!doomed.length) return null;
    // Runs of consecutive ids from one site compress to [ctr, site, n].
    const ids = [];
    for (const n of doomed) {
      const last = ids[ids.length - 1];
      if (last && last[1] === n.site && last[0] + last[2] === n.ctr) last[2]++;
      else ids.push([n.ctr, n.site, 1]);
    }
    const op = { t: 'd', ids };
    this.apply(op);
    return op;
  }

  /**
   * Turn a textarea change (old text -> new text) into ops, by the common prefix and
   * suffix. Returns the ops, already applied.
   */
  edit(next) {
    const prev = this.text;
    if (prev === next) return [];
    const a = [...prev];
    const b = [...next];
    let start = 0;
    while (start < a.length && start < b.length && a[start] === b[start]) start++;
    let endA = a.length;
    let endB = b.length;
    while (endA > start && endB > start && a[endA - 1] === b[endB - 1]) { endA--; endB--; }
    const ops = [];
    if (endA > start) ops.push(this.remove(start, endA - start));
    if (endB > start) ops.push(this.insert(start, b.slice(start, endB).join('')));
    return ops.filter(Boolean);
  }
}

const isId = (x) => Array.isArray(x) && x.length === 2 && Number.isSafeInteger(x[0]) && x[0] > 0 && typeof x[1] === 'string' && SITE.test(x[1]);

/** Ops come from other members' messages: check their shape before touching state. */
export function valid(op) {
  if (!op || typeof op !== 'object') return false;
  if (op.t === 'i') return isId(op.id) && (op.after === null || isId(op.after)) && typeof op.s === 'string' && op.s.length > 0 && op.s.length <= 20_000;
  if (op.t === 'd') {
    return Array.isArray(op.ids) && op.ids.length > 0 && op.ids.length <= 20_000
      && op.ids.every((r) => Array.isArray(r) && r.length === 3 && isId([r[0], r[1]]) && Number.isSafeInteger(r[2]) && r[2] > 0 && r[2] <= 20_000);
  }
  return false;
}

/** A fresh random site id for an editing session. */
export const newSite = () => [...crypto.getRandomValues(new Uint8Array(6))].map((b) => b.toString(16).padStart(2, '0')).join('');
