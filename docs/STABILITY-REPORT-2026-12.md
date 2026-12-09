# Stability work, December 2026

Progress on branch `fix/stability-2026-12` after it was merged into `main` and `develop` at
`69bc25e`. This is an internal engineering report, not an audit. AMS is still
experimental and unaudited.

Every confirmed bug below has a regression test, and each test was checked to fail on the
code before its fix (by running it against the old code or by reverting the fix).

## Completed

### Federation

| Commit | Change |
|---|---|
| `51b9e72` | The federation browser suite can run again on a stack that has already run it: it uses a fresh user and finds the mirror by conversation uid. Two reruns on a used stack: 11 passed, 1 skipped. |
| `05b4806` | The 30-second lookup cache shared between users was narrowed. Only people who already share a conversation with the address get a cached answer, so the cache no longer tells anyone else whether a lookup happened recently; any refused answer clears the cache for that server. The remaining cost, a revocation reaching other users up to 30 s later, is in PROTOCOL.md section 9. |
| `40d0ea7` | Deliveries to a peer that is down are retried for seven days. Before, a row was dropped after 40 tries, about 2.3 hours, so a longer outage lost what was queued. |
| `acb9722` | `php bin/ams federation:status [--warn-after=N]` shows what waits for each peer and exits 2 when the oldest delivery is older than N seconds, for monitoring. |
| `2a8adea`, `81cd566` | The delivery worker keeps running through database and Redis restarts. Reproduced on a local stack before the fix: a Redis restart killed the worker (uncaught `RedisException`), and after a database restart it logged "MySQL server has gone away" every second and never delivered again, while its heartbeat kept the container health check green. After the fix: a row queued right after the database connections were killed went out 3 s later; one queued during a Redis outage went out 2 s after Redis returned. |

### Client

| Commit | Change |
|---|---|
| `ade5063` | Unsent text stays with the conversation it was written for, and a send that fails after the user switched away goes back to its own conversation instead of the open one. |
| `fb5bf88` | A message's action toolbar is built when the message is first hovered or focused, not on every render. Messages with actions take keyboard focus: one tab stop per message instead of about 11 buttons. |
| `66ec752` | Reactions, pins, votes, deletions, thread replies, forwards, scheduled messages and call signals are posted again after a 409 or 403 caused by another member's commit; before, only the composer retried and the rest were dropped with a toast. The composer's own retry also turned an edit that met a commit into a new message; that path is gone. |
| `39bbf6f` | A jump to a pinned or quoted message survives a re-render that arrives during the smooth scroll; before, the render removed the highlight and scrolled back to the bottom. This was the intermittent failure of the polls and pins browser step. |

### Tests and tools

- `npm run soak` (`04bedc3`): a tab left open, 200 messages and 40 conversation switches,
  sampled after forced garbage collection; fails if listeners or DOM nodes keep growing
  while nothing changes. An earlier draft reported a leak that was the test's own undisposed
  Playwright handles.
- `npm run render-bench` (`fb5bf88`): times one render of 200, 1,000 and 3,000 messages.
- The federation benchmark notice lists every sample (`16f9892`).

## Measurements

Client figures are from one machine (AMD Ryzen 5 8400F, Windows 11, Chrome 158, local
`php -S` stack), before and after on the same day. Server and federation figures are from
GitHub runners with the same CPU (AMD EPYC 7763). Details in [BENCHMARKS.md](BENCHMARKS.md).

| | Before | After |
|---|---|---|
| Render of 200 / 1,000 / 3,000 messages (median) | 72.5 / 373 / 1,277 ms | 13.9 / 66.8 / 229 ms |
| Listeners after 200 messages in an open tab | 1,899 | 116 |
| DOM nodes added per message | 36 | about 12 |
| Growth per conversation switch (40 switches) | 0 | 0 |
| Longest peer outage that loses nothing | about 2.3 hours | 7 days |
| Worker after a database restart | never delivers again | delivers within 3 s |
| Worker after a Redis restart | exits | delivers within 2 s of Redis returning |
| Send, 16 concurrent, p50 / p99 (runner) | 49.8 / 92.2 ms | 51.6 / 87.2 ms |
| Federation, 20 messages, p50 / p95 (runner) | 328 / 375 ms | 324 / 548 ms |

The federation p95 got worse between the two runs and is not explained: with 20 messages it
depends on one or two of them, and the old notice did not list them. The send figures are
within the usual spread between runs; the server send path did not change.

CI: run [48328215085](https://github.com/bakill3/AMS/actions/runs/48328215085) passed on
`39bbf6f` and [48329630491](https://github.com/bakill3/AMS/actions/runs/48329630491) on
`acb9722`. The run on `2a8adea` failed PHPStan, which a stale local cache had hidden; fixed in
`81cd566`. Run [48334465271](https://github.com/bakill3/AMS/actions/runs/48334465271) passed
on `16f9892`, which contains every change above.

## Outstanding limitations

- A render still rebuilds the whole thread on every event, so its cost grows with the
  messages loaded (about 0.07 ms each on the machine above). Rendering only what changed is
  not done.
- A shared lookup can delay a revocation reaching other users of the same server by up to
  30 seconds.
- A direct conversation whose MLS group has no device left cannot be recovered: there are
  no MLS external joins, and direct conversations cannot be left and restarted.
- During a Redis outage the delivery worker waits inside the Redis client's reconnect
  attempts and logs nothing until Redis is back.
- The keyboard change was checked in Chrome only; screen readers and mobile browsers were
  not tested.
- The security limitations in [SECURITY.md](../SECURITY.md) are unchanged by this work: for
  people on other servers the device proof is checked by your server, not your browser;
  typing notices carry your session; the peer's own witness set is trust on first use;
  metadata is visible to the server.

## Next priorities

1. Find the federation p95 tail on the next benchmark runs, now that each sample is shown.
2. Multi-device: test the epoch-race retry under several devices joining at once, and
   history sync to a new device while messages arrive.
3. Render only the messages that changed, measured with `render-bench`.
4. Large groups: time a commit and a send in a browser group of 50 to 100 devices; only
   the native core is benchmarked at that size.
5. Deployment: a restart-and-recover check in the Docker end-to-end job (restart the
   database and Redis, then deliver), and a documented backup and restore drill.
6. Security: verify remote device proofs in the browser, not only on the home server.
