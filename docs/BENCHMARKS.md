# Benchmarks

How to reproduce AMS's performance figures, and one recorded run. These numbers are
for comparing versions on similar hardware, not promises about a deployment.

## Running them

- **On GitHub:** the Benchmarks workflow runs on pushes to `bench/**` branches or on
  demand (Actions, Benchmarks, Run workflow; the input sets how many realtime streams to
  open). Results are in the job summary, as notices on the run, and in the `benchmarks`
  artifact, with the runner's CPU, cores and memory.
- **Locally:**
  - Core: `cd core && cargo run --release --locked --example bench` (add `-- --json`).
  - Server, against a running stack: `php bench/server.php http://localhost:8080
    --senders=16 --streams=1000 --docker --json=out.json`. A development setup that
    serves the realtime stream on another port takes `--stream-url=`.
  - Federation, with both stacks up (`COMPOSE_PROFILES=peer docker compose up`):
    `AMS_BENCH_ROUNDS=20 node tests/browser/federation.mjs`.

## What is measured

| Benchmark | What it times |
|-----------|---------------|
| Core | The Rust core natively, release build: key packages, creating a group in one commit, encrypting and decrypting 1 KiB, an update commit for the sender and a receiver, and the size of the stored group state, for groups of 2, 8, 32 and 128. Each figure is a median. The browser runs the same code as WebAssembly, which is slower. |
| Server send | `POST /messages` with a v3 envelope encrypted and signed by the client, so the server runs its real session, CSRF, counter and signature checks. One sender at a time, then 16 senders with one request in flight each. Each sender stays under the send limit (40 per 10 s), so the throughput figure is bounded by that limit, not by the server. |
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

## Observations, not yet investigated

- **Encrypting grows with group size.** Sending an MLS application message should cost
  about the same in any group, but here it grows roughly linearly (0.12 ms at 2 members,
  2.97 ms at 128). That points at per-call work in the wrapper around OpenMLS, such as
  loading or saving group state, rather than at MLS itself.
- **Concurrent sends have a long tail.** Most concurrent sends finish in about 7 ms, but
  the slowest 1% took up to 3.9 s. The cause (database locking, PHP worker count or the
  proxy) has not been measured.
- **Federation delivery is around 300 ms** with both servers on one machine, so it is
  dominated by processing and polling, not the network. Real deployments add the round
  trip between servers.

## Limits of these numbers

Shared runners vary from run to run (the two runs above used different CPUs), so
compare results from the same run or the same machine. The server tests use the v3
send path, because a script can produce valid v3 envelopes without a browser; MLS
sends go through the same storage and fan-out code but were not timed separately.
Browser-side WebAssembly timings are not recorded.
