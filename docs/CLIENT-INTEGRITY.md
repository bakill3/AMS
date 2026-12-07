# Browser client integrity

AMS runs in the browser, and the server that relays messages also serves the JavaScript
and WebAssembly that do the encryption. A server that wants to read messages can serve
code that sends keys somewhere else. Nothing in this document removes that problem. It
describes what AMS does to narrow it, what each measure does and does not stop, and the
options that were considered.

This is an internal study, written by the project. It is not an independent review.

## What AMS does now

**Every script is pinned by the page.** The HTML page carries:

- Subresource Integrity (sha384) on the entry module, the libsodium scripts and the
  stylesheet.
- An import map with an `integrity` entry for every ES module under `public/assets`, so
  modules imported by the entry module (`mls.js`, `crypto.js`, `transparency.js`, the
  wasm glue and the rest) are pinned too. Browsers that support import map integrity
  refuse a module whose bytes differ: Chrome and Edge 127+, Firefox 138+, Safari 18+.
- An `Integrity-Policy: blocked-destinations=(script)` header. Browsers that support it
  (Chrome 138+, Firefox 145+) refuse any script that has no integrity metadata, so a
  module that is not in the import map does not run either.
  It also refuses scripts fetched in `no-cors` mode, so the classic libsodium scripts
  carry `crossorigin="anonymous"`; they are same-origin, so this changes nothing else.
- A `core-wasm-integrity` meta tag. `mls.js` fetches the MLS core with that hash as the
  fetch `integrity`, so the browser rejects a different wasm file before it is compiled.
- A Content Security Policy that allows no inline script except the import map, which
  it allows by its sha256 hash.

The browser suite checks this in CI: in a fresh page it serves an altered module, an
altered wasm file and an unlisted module URL, and requires all three to be refused while
an untouched module loads.

**The wasm can be traced to source.** The committed wasm is rebuilt from the Rust source
in a digest-pinned container on every push, and CI fails if the bytes differ
(`core/build-wasm.sh`). Tagged releases list the wasm in a Sigstore-signed `SHA256SUMS`
with build provenance ([RELEASES.md](RELEASES.md)).

**Anyone can check a live server.** `bin/verify-client.mjs` fetches a server's sign-in
page, reads every pin, compares each with the file at a git revision, and downloads every
pinned file to check the served bytes:

```sh
node bin/verify-client.mjs https://ams.example.org v0.2.1-experimental
```

CI runs it against the Docker stack on every push, so the served client is checked
against the commit it was built from.

## What this protects against

| Attacker | Protected? |
| --- | --- |
| A CDN, cache or proxy between the server and the browser that alters a script or the wasm | Yes, in browsers that support import map integrity. The page pins the bytes and the browser refuses others. |
| A module that was never meant to be loaded, injected under a new URL | Yes, in browsers that support `Integrity-Policy`. |
| Someone who can change files in `public/assets` on the server but not the PHP | No. The pins are computed from those same files when the page is rendered, so changed files are pinned as they are. `verify-client.mjs` would show the difference from a release. |
| The server operator, or anyone who controls the PHP that renders the page | No. They can change the pins along with the code. |
| A server that serves altered code only to one person, or only sometimes | Not prevented. Visible only if that person runs `verify-client.mjs` (or a future verifier) at that moment. |
| Older browsers without import map integrity | Only the entry module, the libsodium scripts and the stylesheet are checked. |

The useful change is that the whole client is now described by a short list of hashes
in one HTML response. That is what an external verifier needs: it can compare one list
against a signed release instead of chasing a module graph.

## Options considered

### Verifier extensions

A browser extension holds the expected hashes and checks the page against them before
code runs. Meta's Code Verify has done this for WhatsApp Web since March 2022, with
Cloudflare holding the expected hash as an independent party. The Freedom of the Press
Foundation's WEBCAT, built for the next SecureDrop, has the developer sign a manifest of
what the application should contain and records it in a public log. The extension checks
the served code against the manifest before anything runs and stops the page if it does
not match.

This is the most realistic next step for AMS, and the pins above are most of the
groundwork. What blocks it today is that AMS pages are rendered per request by PHP: the
HTML carries a CSRF token and server settings, so the page itself cannot be listed in a
manifest. Enrolling would mean serving a static HTML shell that loads the same pinned
modules and fetches per-session values from the API. That is a contained refactor, not
a protocol change.

**Status: recommended next step; not started.**

### WAICT

Web Application Integrity, Consistency and Transparency is a proposed standard that
Mozilla is working on with Cloudflare, the Freedom of the Press Foundation and Meta. The
site commits to a manifest, the browser checks that the code matches it, and manifests
are publicly logged so anyone can audit what was served. As of Mozilla's May 2026 post,
an early prototype exists behind a preference in Firefox Nightly. It would give the same
property as a verifier extension without the extension, and the static shell above would
be the same prerequisite.

**Status: track; not deployable for users yet.**

### Isolated Web Apps

Chrome's Isolated Web Apps ship as a Signed Web Bundle that the browser installs; pages
are not fetched from a live server, so the server cannot change the code after install.
The initial release is limited to a restricted audience, the model is close to shipping a
native app, and it is Chrome only.

**Status: not pursued. Native-style distribution is out of scope for this phase.**

### Service worker pinning

A service worker can cache the client on first visit and refuse code that is not signed
by a release key. It protects visits after the first one only, and browsers re-fetch the
service worker script itself from the server (at least every 24 hours), so a server can
replace the worker that does the checking. It also stops working when the user clears site
data. It raises the cost of an attack for some users while looking stronger than it is.

**Status: not adopted.**

### Logging releases in the transparency log

The server already runs a key-transparency log with external witnesses. The release pins
(the import map and wasm hash of each tagged release) could be appended to it, so a
witness could flag a server whose served pins never appeared in a release. The browser
cannot rely on this check, because it runs code from the same server. Witnesses and
`verify-client.mjs` can.

**Status: possible later; depends on the static shell for a stable list of pins.**

## Remaining limitations

- A malicious or compromised server can still serve any client it likes. Every measure
  above either detects that from outside the browser or depends on a party other than
  the server.
- `verify-client.mjs` checks what it was served, from where it ran, at the time it ran.
- The pins cover the modules a page imports, the wasm core, the libsodium scripts and
  the stylesheet. The on-device AI worker (`ai-worker.js`) is started with `new Worker`
  and loads its model code from `/ai`; the browser does not check either against a pin.
- Each hash is cached in the system temporary directory, keyed by the file's path,
  modification time and size, so pages do not rehash the client on every request. Anyone
  who can write to that directory can make the server pin wrong hashes, which breaks the
  client for visitors; to serve them different code they would also need write access to
  `public/assets`.
