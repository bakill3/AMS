// Animated "atmospheric noise" backdrop: 3D value noise rendered at low resolution
// and blurred by CSS into a slow-moving aurora. Purely decorative.

const STOPS = [
  [0.0, [7, 10, 18]],
  [0.38, [17, 20, 52]],
  [0.55, [55, 48, 163]],
  [0.68, [79, 70, 229]],
  [0.78, [20, 184, 166]],
  [0.88, [94, 234, 212]],
  [1.0, [232, 121, 249]],
];

function buildPalette() {
  const lut = new Uint8ClampedArray(256 * 3);
  for (let i = 0; i < 256; i++) {
    const t = i / 255;
    let k = 0;
    while (k < STOPS.length - 2 && t > STOPS[k + 1][0]) k++;
    const [t0, c0] = STOPS[k];
    const [t1, c1] = STOPS[k + 1];
    const f = Math.min(1, Math.max(0, (t - t0) / (t1 - t0)));
    for (let c = 0; c < 3; c++) lut[i * 3 + c] = c0[c] + (c1[c] - c0[c]) * f;
  }
  return lut;
}

function makeNoise() {
  const perm = new Uint8Array(512);
  const p = Array.from({ length: 256 }, (_, i) => i);
  const rnd = crypto.getRandomValues(new Uint32Array(256));
  for (let i = 255; i > 0; i--) {
    const j = rnd[i] % (i + 1);
    [p[i], p[j]] = [p[j], p[i]];
  }
  for (let i = 0; i < 512; i++) perm[i] = p[i & 255];
  const val = new Float32Array(256);
  const vr = crypto.getRandomValues(new Uint32Array(256));
  for (let i = 0; i < 256; i++) val[i] = vr[i] / 0xffffffff;

  const fade = (t) => t * t * (3 - 2 * t);
  const lerp = (a, b, t) => a + (b - a) * t;
  const h = (x, y, z) => val[perm[perm[perm[x & 255] + (y & 255)] + (z & 255)]];

  return function noise3(x, y, z) {
    const xi = Math.floor(x), yi = Math.floor(y), zi = Math.floor(z);
    const xf = x - xi, yf = y - yi, zf = z - zi;
    const u = fade(xf), v = fade(yf), w = fade(zf);
    const x00 = lerp(h(xi, yi, zi), h(xi + 1, yi, zi), u);
    const x10 = lerp(h(xi, yi + 1, zi), h(xi + 1, yi + 1, zi), u);
    const x01 = lerp(h(xi, yi, zi + 1), h(xi + 1, yi, zi + 1), u);
    const x11 = lerp(h(xi, yi + 1, zi + 1), h(xi + 1, yi + 1, zi + 1), u);
    return lerp(lerp(x00, x10, v), lerp(x01, x11, v), w);
  };
}

export function mountNoise(canvas) {
  const ctx = canvas.getContext('2d', { alpha: false });
  if (!ctx) return () => {};

  const W = 96;
  const H = 60;
  canvas.width = W;
  canvas.height = H;
  const image = ctx.createImageData(W, H);
  const lut = buildPalette();
  const noise = makeNoise();
  const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;

  let t = Math.random() * 100;
  let raf = 0;
  let last = 0;

  function frame(now) {
    raf = requestAnimationFrame(frame);
    if (now - last < 50) return; // ~20 fps is plenty for a blurred backdrop
    if (canvas.offsetParent === null) return; // hidden (e.g. a conversation is open): skip the work
    last = now;
    t += 0.012;

    const d = image.data;
    for (let y = 0; y < H; y++) {
      for (let x = 0; x < W; x++) {
        const nx = x / W, ny = y / H;
        let v = noise(nx * 3.2, ny * 2.4 + t * 0.35, t) * 0.6
          + noise(nx * 7, ny * 5 - t * 0.5, t * 1.7 + 10) * 0.28
          + noise(nx * 15, ny * 11, t * 2.6 + 20) * 0.12;
        // Stretch the mid-band into vivid ribbons and fade towards the bottom.
        v = Math.min(1, Math.max(0, (v - 0.28) / 0.44)) * (1 - ny * 0.3);
        const idx = Math.min(255, Math.max(0, Math.round(v * 255))) * 3;
        const o = (y * W + x) * 4;
        d[o] = lut[idx];
        d[o + 1] = lut[idx + 1];
        d[o + 2] = lut[idx + 2];
        d[o + 3] = 255;
      }
    }
    ctx.putImageData(image, 0, 0);
    if (reduced) cancelAnimationFrame(raf);
  }

  function start() { if (!raf) raf = requestAnimationFrame(frame); }
  function stop() { cancelAnimationFrame(raf); raf = 0; }

  const onVisibility = () => (document.hidden ? stop() : start());
  document.addEventListener('visibilitychange', onVisibility);
  start();

  return () => {
    stop();
    document.removeEventListener('visibilitychange', onVisibility);
  };
}

export function mountAllNoise(root = document) {
  root.querySelectorAll('canvas[data-noise]').forEach((c) => mountNoise(c));
}
