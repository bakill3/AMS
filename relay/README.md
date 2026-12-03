# AMS privacy relay

A single PHP file that forwards sealed-sender posts to an AMS server without being
able to read them. Browsers that choose a relay in Settings send their MLS messages
through it, so the AMS server never sees their address. It is meant to be run by
someone other than the AMS operator: the point is that no single party sees both
who is posting and what group the post is for.

## What each party sees

| Party | Sees | Does not see |
| --- | --- | --- |
| Relay | The browser's address, the target server, the time and size of each post | The conversation, the message, whether the server accepted it |
| AMS server | The relay's address, the conversation, the sealed MLS message | The browser's address |

A relay and a server run by the same person learn nothing less than the server
alone would. Timing is not hidden either; cover traffic (Settings, Traffic) is the
tool for that.

## Running one

```sh
RELAY_TARGETS=https://chat.example.org php -S 0.0.0.0:8092 -t relay relay/index.php
```

`RELAY_TARGETS` is the comma-separated list of AMS origins this relay forwards to.
Without it the relay forwards nothing, so it cannot be used as an open proxy. An
entry may map a public origin to an internal address, `http://localhost:8080=http://proxy`,
which `docker-compose.yml` uses to reach the stack's own proxy.

Put it behind TLS in production (Caddy, nginx) and give the AMS operator the public
origin. They list it in `RELAY_URLS`; the server then adds it to the page's
Content-Security-Policy and offers it in Settings. Browsers only ever talk to relays
the server lists.

## How a post travels

1. The browser fetches `GET /api/relay/key` from its home server: an X25519 public key
   signed with the transparency log key. The browser checks the signature against the
   log key its audit pinned.
2. It seals `{path, body, reply_key}` to that key with libsodium's `crypto_box_seal`,
   where `reply_key` is a fresh X25519 key for this one request, and posts
   `{target, sealed}` to the relay with no cookies.
3. The relay posts `{sealed}` to `target/api/relay/inbox` with no client address and no
   identifying headers.
4. The server opens the box, accepts only paths of the form
   `/api/mls/conversations/{id}/sealed`, runs the same checks as a direct sealed post,
   and returns `{status, body}` sealed to `reply_key`. The HTTP status to the relay is
   200 whether or not the post was accepted.
5. The relay returns the sealed answer; the browser opens it.

Requirements: PHP 8.2 or newer with ext-curl and ext-json. No database, no state.
