// On-device AI. Models run in a worker on this device; text, queries and vectors never
// leave it. Vectors live only in memory for the tab: they describe what messages mean, so
// they get no less protection than the messages, and are rebuilt when the tab reopens.

const PREF = 'ams.ai';
const BATCH = 32;

let ready;          // Promise<features|null>
let worker = null;
let nextId = 0;
const pending = new Map();
const vectors = new Map(); // key -> { text, vec }

/** Features the server installed (bin/ams ai:fetch), or null when it has none. */
export function available() {
  ready ??= fetch('/ai/ready.json', { cache: 'no-cache' })
    .then((r) => (r.ok ? r.json() : null))
    .then((j) => (j && typeof j.features === 'object' ? j.features : null))
    .catch(() => null);
  return ready;
}

/** Whether the user turned on-device AI on for this browser. Off by default: models are tens of MB. */
export function enabled() {
  try { return localStorage.getItem(PREF) === '1'; } catch { return false; }
}

export function setEnabled(on) {
  try { on ? localStorage.setItem(PREF, '1') : localStorage.removeItem(PREF); } catch { /* storage unavailable */ }
  if (!on) {
    worker?.terminate();
    worker = null;
    vectors.clear();
    for (const { reject } of pending.values()) reject(new Error('On-device AI was turned off'));
    pending.clear();
  }
}

function call(op, args) {
  if (!worker) {
    worker = new Worker('/assets/ai-worker.js', { type: 'module' });
    worker.onmessage = ({ data: { id, result, error } }) => {
      const p = pending.get(id);
      if (!p) return;
      pending.delete(id);
      error ? p.reject(new Error(error)) : p.resolve(result);
    };
    worker.onerror = (e) => {
      e.preventDefault();
      for (const { reject } of pending.values()) reject(new Error('The on-device model could not start'));
      pending.clear();
      worker?.terminate();
      worker = null;
    };
  }
  const id = ++nextId;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    worker.postMessage({ id, op, args });
  });
}

async function embedModel() {
  const model = (await available())?.embed;
  if (!model) throw new Error('This server has no on-device embedding model installed');
  return model;
}

/** Normalised embeddings, one Float32Array per text. */
export async function embed(texts) {
  const { vectors: out } = await call('embed', { model: await embedModel(), texts });
  return out;
}

const dot = (a, b) => {
  let s = 0;
  for (let i = 0; i < a.length; i++) s += a[i] * b[i];
  return s;
};

/**
 * Rank items by meaning. items: [{ key, text }]; returns [{ key, score }] above minScore,
 * best first. Vectors already computed for the same key and text are reused.
 * shouldStop() lets a caller abandon the work when a newer query arrives.
 */
export async function rank(query, items, { minScore = 0.3, limit = 20, onProgress, shouldStop } = {}) {
  const todo = items.filter(({ key, text }) => vectors.get(key)?.text !== text);
  for (let i = 0; i < todo.length; i += BATCH) {
    if (shouldStop?.()) return null;
    const batch = todo.slice(i, i + BATCH);
    const out = await embed(batch.map((x) => x.text));
    batch.forEach(({ key, text }, j) => vectors.set(key, { text, vec: out[j] }));
    onProgress?.(Math.min(i + BATCH, todo.length), todo.length);
  }
  if (shouldStop?.()) return null;
  const [q] = await embed([query]);
  return items
    .map(({ key }) => ({ key, score: dot(q, vectors.get(key).vec) }))
    .filter((r) => r.score >= minScore)
    .sort((a, b) => b.score - a.score)
    .slice(0, limit);
}
