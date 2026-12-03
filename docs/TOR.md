# Running AMS as a Tor hidden service

Sealed sender stops the server from reading who wrote a message, but the HTTP
request that carries it still arrives from the sender's IP address. Serving the
app on an onion address closes that gap for anyone who uses Tor Browser: the
server sees a Tor circuit, not a network address, and the connection is
end-to-end encrypted and authenticated by the onion key without a certificate
authority.

## Turn it on

The Docker stack ships a `tor` service behind a compose profile, so the default
`docker compose up` does not start it.

```sh
docker compose --profile tor up -d
docker compose exec tor cat /var/lib/tor/ams/hostname
```

The second command prints the v3 onion address. Put it in `.env`:

```
ONION_ADDRESS=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx.onion
```

and restart the web container. From then on every clear-web response carries an
`Onion-Location` header, which Tor Browser turns into a "visit the onion
version" prompt, and the chat footer shows an onion badge when the page was
loaded through the onion address.

The hidden-service keys live in the `tor_data` volume. Back it up if the address
has to survive a rebuild; losing it means a new address.

## What it does and does not change

- The server no longer learns the IP address of a visitor who comes in over
  Tor. That includes sealed posts, which were the last place the network
  address leaked.
- Timing is unchanged. A server that watches when each group receives a
  message can still correlate activity. Traffic shaping is a separate item on
  the roadmap.
- Nothing in the protocol changes. Keys, the transparency log and the entropy
  ledger behave the same on both addresses. The log key and witness set a
  browser pins on the clear-web address do not carry over to the onion origin
  because browser storage is per origin, so the first visit on each pins
  independently.
- Passkeys are bound to the relying-party ID, which defaults to the request
  host. A passkey registered on the clear-web host will not work on the onion
  host unless `WEBAUTHN_RP_ID` is set to a value both share, and the onion host
  cannot share one. Expect to register a second passkey or use the password.
- The realtime stream is proxied by Caddy on the same onion origin, so
  `REALTIME_PUBLIC_URL` should stay unset or same-origin when serving over Tor.

## Verifying

Open the onion address in Tor Browser, sign in, and check the footer for the
onion badge. `curl -sI https://your-clear-web-host/login | grep -i onion` on
the clear-web side should show the `Onion-Location` header.
