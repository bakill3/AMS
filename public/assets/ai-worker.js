// Runs the on-device models off the main thread. Everything it loads comes from this
// server's /ai/ directory (installed by bin/ams ai:fetch); remote model hubs and CDNs are
// switched off, so neither the text nor the fact that AI is in use leaves the browser.
import { env, pipeline } from '/ai/transformers.min.js';

env.allowRemoteModels = false;
env.allowLocalModels = true;
env.localModelPath = '/ai/models/';
env.backends.onnx.wasm.wasmPaths = {
  mjs: '/ai/ort/ort-wasm-simd-threaded.asyncify.mjs',
  wasm: '/ai/ort/ort-wasm-simd-threaded.asyncify.wasm',
};
// Threads need cross-origin isolation, which this app does not enable.
env.backends.onnx.wasm.numThreads = 1;

const loaded = new Map();

async function load(task, model) {
  const key = `${task}:${model}`;
  if (!loaded.has(key)) {
    const make = async () => {
      // Ask for an adapter first: a failed WebGPU start leaves the runtime unable to fall
      // back, and many browsers expose navigator.gpu without a usable GPU behind it.
      if (await navigator.gpu?.requestAdapter().catch(() => null)) {
        try {
          return { run: await pipeline(task, model, { device: 'webgpu', dtype: 'q8' }), device: 'webgpu' };
        } catch { /* adapter refused the model; fall back to WebAssembly */ }
      }
      return { run: await pipeline(task, model, { device: 'wasm', dtype: 'q8' }), device: 'wasm' };
    };
    const p = make();
    loaded.set(key, p);
    p.catch(() => loaded.delete(key));
  }
  return loaded.get(key);
}

const handlers = {
  async embed({ model, texts }) {
    const { run, device } = await load('feature-extraction', model);
    const out = await run(texts, { pooling: 'mean', normalize: true });
    // One Float32Array per text, transferred rather than copied.
    const [n, dim] = out.dims;
    const vectors = [];
    for (let i = 0; i < n; i++) vectors.push(out.data.slice(i * dim, (i + 1) * dim));
    return { result: { vectors, device }, transfer: vectors.map((v) => v.buffer) };
  },
};

self.onmessage = async ({ data: { id, op, args } }) => {
  try {
    const handler = handlers[op];
    if (!handler) throw new Error(`unknown operation ${op}`);
    const { result, transfer } = await handler(args);
    self.postMessage({ id, result }, transfer);
  } catch (e) {
    self.postMessage({ id, error: String(e?.message ?? e) });
  }
};
