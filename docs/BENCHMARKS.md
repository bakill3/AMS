# Benchmarks

How to reproduce AMS's performance figures, and one recorded run. These numbers are
for comparing versions on similar hardware, not promises about a deployment.

## Running them

- On GitHub, the Benchmarks workflow runs on pushes to `bench/**` branches or on
  demand (Actions, Benchmarks, Run workflow; the input sets how many realtime streams to
  open). Results are in the job summary, as notices on the run, and in the `benchmarks`
  artifact, with the runner's CPU, cores and memory.
- Locally:
  - Core: `cd core && cargo run --release --locked --example bench` (add `-- --json`).
  - Server, against a running stack: `php bench/server.php http://localhost:8080
    --senders=16 --streams=1000 --docker --json=out.json`. A development setup that
    serves the realtime stream on another port takes `--stream-url=`.
  - Federation, with both stacks up (`COMPOSE_PROFILES=peer docker compose up`):
    `AMS_BENCH_ROUNDS=20 node tests/browser/federation.mjs`.
  - Client rendering, against a running stack: `cd tests/browser && npm run render-bench`
    (`SIZES=200,1000,3000`, `BENCH_JSON=out.json`).
  - Memory of a tab left open: `cd tests/browser && npm run soak` (`MESSAGES`, `CYCLES`,
    `SOAK_JSON`). It fails if listeners or DOM nodes keep growing while nothing changes.

## What is measured

| Benchmark | What it times |
|-----------|---------------|
| Core | The Rust core natively, release build: key packages, creating a group in one commit, encrypting and decrypting 1 KiB, an update commit for the sender and a receiver, and the size of the stored group state, for groups of 2, 8, 32 and 128. Also, separately: reading a group's state (`epoch()`, which does nothing else), the whole-client snapshot the browser saves after every encrypt and decrypt, and the two together as one browser send. Each figure is a median. The browser runs the same code as WebAssembly, which is slower. |
| Server send | `POST /messages` with a v3 envelope encrypted and signed by the client, so the server runs its real session, CSRF, counter and signature checks. One sender at a time, then 16 senders with one request in flight each. Each sender stays under the send limit (40 per 10 s), so the throughput figure is bounded by that limit, not by the server. The concurrent run also reports how many requests took over 1 s, the 12 slowest, and the slowest first request per sender; the notices step warns when the slowest exceeds 1 s. |
| Fan-out | One account holds N open realtime streams; one message is posted and the time until every stream has it is recorded, three times. Memory per container comes from `docker stats` while the streams are open. |
| Federation | 20 messages from a click on one server to the message showing on the other user's screen: MLS encryption, the first server, the signed server-to-server hop, the second server, its stream and decryption in the browser. |

## Recorded run

Commit `4212e9b`, GitHub-hosted runner: Intel Xeon 6973P-C, 4 cores, 16 GB, Linux
7.0 (Azure). Both stacks ran under Docker Compose on the same machine, so network
latency between servers is near zero.

### Core (native)

| Group size | Create group | Encrypt 1 KiB | Decrypt 1 KiB | Update, sender | Update, receiver | Stored state |
|-----------:|-------------:|--------------:|--------------:|---------------:|-----------------:|-------------:|
| 2 | 1.97 ms | 0.12 ms | 0.17 ms | 1.44 ms | 1.08 ms | 40 KiB |
| 8 | 5.80 ms | 0.29 ms | 0.34 ms | 3.11 ms | 1.81 ms | 103 KiB |
| 32 | 20.2 ms | 0.86 ms | 0.90 ms | 8.06 ms | 3.50 ms | 288 KiB |
| 128 | 88.7 ms | 2.97 ms | 3.03 ms | 25.5 ms | 9.10 ms | 959 KiB |

A key package on the hybrid suite takes 0.46 ms. Olm encrypt plus decrypt of 1 KiB:
0.05 ms; Megolm: 0.10 ms.

### Server

| Measurement | Result |
|-------------|--------|
| Send, one request at a time (38 requests) | p50 5.2 ms, p95 6.5 ms, max 7.2 ms |
| Send, 16 senders concurrently (608 requests, none failed) | 147 per second; p50 6.9 ms, p95 11.3 ms, p99 2.9 s, max 3.9 s |
| Realtime streams opened | 1,000 of 1,000 |
| One message to all 1,000 streams (three rounds) | first stream 19 to 27 ms, all streams 37 to 43 ms |

Memory with 1,000 streams open: realtime server 37 MiB (9 MiB idle), Caddy proxy 113 MiB
(12 MiB idle), PHP web 39 MiB, MariaDB 104 MiB.

### Federation

20 messages across the two servers, click to screen: p50 316 ms, p95 340 ms. A second
run on another runner gave p50 298 ms, p95 366 ms.

## Investigated

### MLS encryption grew with group size

The recorded run showed encrypting 1 KiB growing roughly linearly with the group (0.12 ms
at 2 members, 2.97 ms at 128). The bench now isolates the parts of a call. Native release
build, AMD Ryzen 5 8400F, Windows 11, before and after the change, one run each:

| Group size | Encrypt, before | Encrypt, after | Decrypt, before | Decrypt, after | Read group state, before | Read group state, after |
|-----------:|----------------:|---------------:|----------------:|---------------:|-------------------------:|------------------------:|
| 2 | 0.10 ms | 0.07 ms | 0.13 ms | 0.06 ms | 0.05 ms | under 0.001 ms |
| 8 | 0.24 ms | 0.05 ms | 0.27 ms | 0.06 ms | 0.19 ms | under 0.001 ms |
| 32 | 0.70 ms | 0.05 ms | 0.73 ms | 0.06 ms | 0.64 ms | under 0.001 ms |
| 128 | 2.75 ms | 0.06 ms | 2.79 ms | 0.06 ms | 2.41 ms | under 0.001 ms |

Cause: every `MlsClient` call loaded the group from the key store (`MlsGroup::load`),
which deserialises the ratchet tree and the rest of the group state. Reading the state
alone (`epoch()`) cost 2.41 ms of the 2.75 ms encrypt at 128 members. MLS itself does
not grow with the group.

Change: the core keeps loaded groups in memory between calls. The key store is still
the source of truth: OpenMLS writes every change (a ratchet step, a deleted message key,
a new epoch) to it before the call returns, so the snapshot, forward secrecy and the
browser's save-before-send order are unchanged. A call that fails drops the cached group,
and the next call reads it from the store again, as every call did before. A test checks
that a snapshot taken after cached calls carries on the ratchet and does not bring back
used message keys.

Update commits got cheaper too (sender at 128 members: 20.8 to 11.2 ms; receiver: 10.8
to 5.8 ms), because they also read the group several times.

What still grows: the browser saves a snapshot of the whole client after every encrypt
and decrypt, before the ciphertext leaves, so that a closed tab cannot reuse a message
key. Natively that snapshot costs 0.07 ms at 2 members and 0.91 ms at 128 (it is 959 KiB
at 128); the browser also seals it and writes it to localStorage. Encrypt plus snapshot,
the browser's send, went from 3.51 to 0.94 ms at 128 members natively. Before, a browser
send also read the group a second time to derive the delivery tag, so it paid the load
twice. Saving only the parts that changed would need a new storage format and is left
open.

### The concurrent send tail

The recorded run had p95 11.3 ms but p99 2.9 s and max 3.9 s over 608 requests in about
4.1 s. A cliff between p95 and p99 means a small group of requests, around 2%, waited
seconds while the rest ran normally.

Measured locally against the same code and schema (MariaDB and Redis, Windows, no opcache,
so each request takes about 45 to 60 ms here): with the 16 senders spread over 8
`php -S` processes, two runs gave p50 98 and 126 ms, p99 158 and 221 ms, max 204 and
253 ms, and no request over 1 s. That matches two requests queued per process,
so database locks, Redis, the rate limiter and the disk do not explain a multi-second
tail. One `php -S` serves one request at a time, so on a single process 16 senders
queue (p50 720 ms, max 917 ms); that is not what production runs.

Production is Apache prefork with mod_php (the `php:8.3-apache` image) behind Caddy.
Prefork gives each open connection a whole process, idle keep-alive time included, and
Caddy keeps its upstream connections open. With 16 requests in flight, 16 upstream
connections need 16 processes; prefork starts 5 and adds 1, 2, 4, then 8 per second. The
requests on the other connections wait in the listen backlog for a new process, about
11 of 608 (1.8%), for 1 to 4 s, and the run lasts about 4 s. That matches all four
recorded figures.

Change: `KeepAlive Off` in `docker/apache.conf`, so a process is free as soon as it has
sent its response, and a queued request waits for one request to finish rather than for
a spawn. Browsers keep their connections to Caddy; only the internal hop reconnects.
The concurrent run now reports the requests over 1 s, the 12 slowest and the slowest first
request per sender, and the notices step warns when any send takes over 1 s.

Runs since the change (GitHub-hosted runners, 4 cores, same 16 senders and 608 requests):

| Run | Runner CPU | p50 | p95 | p99 | max | over 1 s |
|---|---|---|---|---|---|---|
| 33d0274, Dec 5 | EPYC 9V45 | 29.7 ms | 37.4 ms | 40.1 ms | 48.2 ms | 0 |
| 7a369b3, Dec 9 | EPYC 9V74 | 42.5 ms | 790 ms | 1391 ms | 1399 ms | 16 |
| 193332d, Dec 9 | EPYC 7763 | 49.8 ms | 69.2 ms | 92.2 ms | 102 ms | 0 |
| 2a8adea, Dec 9 | EPYC 7763 | 51.6 ms | 72.4 ms | 87.2 ms | 91.7 ms | 0 |

The 7a369b3 run does not look like the old tail. All 16 slow requests took 1.39 to 1.40 s,
as many as were in flight, so they stalled together; no sender's first request was slow
(at most 96 ms); and the one-at-a-time run on the same runner had p99 121 ms against
8.9 ms on the other two. That points at the runner's storage rather than at Apache, but
the run could not show it. The benchmark now also records, over the concurrent phase,
the host's I/O stall time (Linux pressure stall information, `io_stall_some_ms` and
`io_stall_full_ms`) and the Redis AOF fsyncs that were slow enough to hold writes back
(`redis_delayed_fsyncs`). On 193332d those were 46 ms, 7.6 ms and 0. Three runs are too
few to call the tail gone; a future warning will say whether a stall came from the disk.

### A long thread cost a full rebuild per event

The client rebuilds the open thread on every new message, reaction, receipt or refresh.
A soak run (200 messages, then 40 switches away and back, sampled after a forced garbage
collection) showed each message adding exactly 9 event listeners and 36 DOM nodes, and
switching adding nothing. Of those nodes, about 30 were the message's action toolbar
(six reactions, reply, forward, edit, pin, delete, with their icons), hidden with
`opacity: 0` and so still styled and laid out. A CPU profile of a render of 1,000
messages put most of the time in layout forced by the scroll reads at the end of the
render, and 9% in parsing icon markup.

Change (`thread.js`, `dom.js`): a toolbar is built when the pointer or keyboard focus first
reaches its message, and each message that has actions takes focus (`tabindex=0`), so the
keyboard reaches one stop per message instead of about 11 buttons. Icons are parsed once
and cloned.

Measured on one machine (AMD Ryzen 5 8400F, 16 GB, Windows 11, Chrome 158, local `php -S`
stack) by filling the page's thread with readable copies of a text message and timing
15 renders, the method `render-bench` uses; medians, before and after on the same day:

| Messages | Before | After | Elements before | Elements after |
|---|---|---|---|---|
| 200 | 72.5 ms | 13.9 ms | 6,272 | 1,869 |
| 1,000 | 373 ms | 66.8 ms | 31,341 | 9,335 |
| 3,000 | 1,277 ms | 229 ms | 94,002 | 28,002 |

The soak test after the change: 200 messages took the tab from 103 to 116 listeners
(before: 100 to 1,899) and from 743 to 3,146 DOM nodes (before: 691 to 7,878), about 12
nodes a message; the JS heap grew 0.4 MB per 100 messages in both runs, and switching
conversations still added nothing.

Two later runs of `render-bench` itself on the same machine gave 15.7, 78.8 and 251 ms for
200, 1,000 and 3,000 messages, and 79.6 and 245 ms for 1,000 and 3,000, so runs differ by
up to about 20%; the reduction is about five times either way.

A render still rebuilds every message, so its cost still grows linearly with what is
loaded: about 0.07 ms per message after the change, against 0.4 ms before. A thread opens
with its last 50 messages and adds 50 each time the reader scrolls to the top, so it holds
1,000 only after 19 such loads. Loaded pages, and messages that arrive, stay for as long
as the tab is open.
Rendering only what changed would remove the remaining linear cost; it is not done.

An earlier draft of the soak test reported growth of about 9 listeners and 37 nodes per
switch. That was the test itself: Playwright's `waitForSelector` returns an element handle,
and an undisposed handle keeps its element and everything under it alive. The soak test
now disposes every handle.

### The intermittent property test failure

Reproduced with `PROPTEST_CASES=5000`: `olm_round_trips_and_rejects_damage` accepted an
Olm message with one bit flipped. vodozemac checks the MAC (and Megolm's signature) over a
re-encoding of the parsed fields, not over the bytes it received. Protobuf skips unknown
fields and reads a missing one as zero, so turning the tag of a field that holds zero
(chain index 0, message index 0) into an unknown tag decodes to the same message. The
plaintext cannot change, but one message had many accepted encodings, and the test failed
whenever the random damage hit that byte with a suitable mask. The core now refuses Olm
and Megolm messages that are not the exact encoding of what they decode to. Five further
runs of 5,000 cases with fresh seeds passed. CI now also puts the seed of a failing
property in the failure annotation.

### Two runs on the same runner CPU

193332d and 2a8adea both ran on an AMD EPYC 7763 (4 cores), so they can be compared.
Between them, only federation lookups, the delivery queue and the browser client changed;
the server send path did not.

| | 193332d | 2a8adea |
|---|---|---|
| Send, one at a time, p50 | 7.83 ms | 8.3 ms |
| Send, 16 concurrent, per second | 308 | 297 |
| Fan-out to 1,000 streams, all delivered (3 rounds) | 46.8 to 50.3 ms | 48.2 to 51.3 ms |
| Federation, 20 messages, p50 | 328 ms | 324 ms |
| Federation, 20 messages, p95 | 375 ms | 548 ms |

Everything but the federation p95 is within a few percent, which is the usual spread
between runs. The p95 of 20 messages is decided by the slowest one or two. Each message's
time was only in the run's artifact, so the higher tail is not explained; the notice now
lists every sample in order. It is recorded here as a worse result, to be checked on the
next runs.

## Still open

- Federation delivery takes around 300 ms with both servers on one machine, so it is
  dominated by processing and polling, not the network. Real deployments add the round
  trip between servers.

## Limits of these numbers

Shared runners vary from run to run (the two runs above used different CPUs), so
compare results from the same run or the same machine. The server tests use the v3
send path, because a script can produce valid v3 envelopes without a browser; MLS
sends go through the same storage and fan-out code but were not timed separately.
Browser-side WebAssembly timings are not recorded.
