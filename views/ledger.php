<main class="public">
    <header class="public-head">
        <a class="brand" href="/"><img src="/assets/logo.svg" alt="" width="32" height="32"><span>AMS</span></a>
        <nav><a href="/ledger" class="active">Entropy ledger</a><a href="/transparency">Key transparency</a><a href="/login">Open AMS</a></nav>
    </header>

    <section class="public-hero">
        <canvas class="noise-canvas" data-noise></canvas>
        <div class="public-hero-inner">
            <p class="eyebrow">Auditable randomness</p>
            <h1>The entropy <span class="grad">ledger.</span></h1>
            <p class="lead">
                Every batch of atmospheric noise AMS ever used, exactly as random.org signed it. Your browser checks each
                RSA-4096 signature right now, on this page. Serial numbers are consecutive per API key, so a missing number
                means a batch was requested but never shown here.
            </p>
            <div class="stats" id="ledger-stats"></div>
        </div>
    </section>

    <section class="public-body">
        <div class="explainer">
            <div><strong>1 · Signed at the source</strong><span>random.org generates the bytes from radio noise and signs the result with its private key, including a serial number and AMS's commitment ("conversation key seeds").</span></div>
            <div><strong>2 · Verified in the browser</strong><span>Before a key is made, the creator's browser checks the signature against random.org's pinned public key. A forged batch is refused.</span></div>
            <div><strong>3 · Mixed, never exposed</strong><span>Each 32-byte chunk is mixed with 32 secret local bytes. Publishing the noise reveals nothing about any key.</span></div>
        </div>
        <div id="batches" class="batches"><p class="muted">Loading the ledger…</p></div>
        <p class="fine center">
            Verify offline: save a batch's <code>random</code> JSON and signature, then
            <code>openssl dgst -sha512 -verify randomorg.pub -signature sig.bin random.json</code> with the key from
            <a href="https://api.random.org/server.crt">api.random.org/server.crt</a>. JSON: <a href="/api/ledger">/api/ledger</a>.
        </p>
    </section>
</main>
