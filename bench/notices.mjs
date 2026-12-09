// Prints benchmark results as GitHub notices, one per table, so they can be read from the
// API without a token. Usage: node bench/notices.mjs <results dir>
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const dir = process.argv[2] ?? 'bench/out';
const read = (name) => (existsSync(join(dir, name)) ? readFileSync(join(dir, name), 'utf8') : null);
const lines = (text) => text.trim().split(/\r?\n/);
const notice = (title, rows) => console.log(`::notice title=${title}::${rows.join('%0A')}`);
const flat = (o) => Object.entries(o).filter(([, v]) => typeof v !== 'object').map(([k, v]) => `${k}=${v}`).join(' ');

const runner = read('runner.txt');
if (runner) notice('runner', lines(runner));
const core = read('core.json');
if (core) notice('core', JSON.parse(core).map((r) => `${r.name}: ${r.value} ${r.unit}`));
const server = read('server.json');
if (server) {
  const j = JSON.parse(server);
  notice('server', [
    `send, one at a time: ${flat(j.send_sequential)}`,
    `send, concurrent: ${flat(j.send_concurrent)}`,
    `streams connected: ${j.streams_connected} of ${j.streams}`,
    ...j.fanout.map((r, i) => `fan-out round ${i + 1}: ${flat(r)}`),
    ...Object.entries(j.docker_with_streams_open ?? {}).map(([n, v]) => `with streams open: ${n} memory ${v.memory} cpu ${v.cpu}`),
  ]);
  // Regression guard for the multi-second tail on concurrent sends (docs/BENCHMARKS.md).
  if (j.send_concurrent.max_ms > 1000) {
    console.log(`::warning title=concurrent send tail::max ${j.send_concurrent.max_ms} ms, ${j.send_concurrent.over_1s ?? '?'} requests over 1 s, slowest ${j.send_concurrent.slowest_ms ?? '?'} ms; host I/O stall (all tasks) ${j.send_concurrent.io_stall_full_ms ?? '?'} ms, Redis delayed fsyncs ${j.send_concurrent.redis_delayed_fsyncs ?? '?'}`);
  }
}
const idle = read('docker-idle.txt');
if (idle) notice('docker idle', lines(idle));
