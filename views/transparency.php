<main class="public">
    <header class="public-head">
        <a class="brand" href="/"><img src="/assets/logo.svg" alt="" width="32" height="32"><span>AMS</span></a>
        <nav><a href="/ledger">Entropy ledger</a><a href="/transparency" class="active">Key transparency</a><a href="/login">Open AMS</a></nav>
    </header>

    <section class="public-hero">
        <canvas class="noise-canvas" data-noise></canvas>
        <div class="public-hero-inner">
            <p class="eyebrow">Key transparency</p>
            <h1>An append-only log of <span class="grad">every public key.</span></h1>
            <p class="lead">
                End-to-end encryption is only as good as the public keys you encrypt to. AMS commits every key binding to a
                Merkle tree (RFC 9162, the Certificate Transparency design) and signs each tree head. Clients check every device key
                they look up against the log, prove the log only ever grows, and warn if it lists a key its owner never made.
            </p>
            <div class="stats" id="tlog-stats"></div>
        </div>
    </section>

    <section class="public-body">
        <div class="head-card" id="tlog-head"></div>
        <div id="tlog-entries" class="entries"><p class="muted">Loading the log…</p></div>
        <p class="fine center">
            Monitor it yourself: <a href="/api/transparency/head">/api/transparency/head</a> ·
            <a href="/api/transparency/entries">/api/transparency/entries</a>. Recompute the root from the leaves and check the
            Ed25519 signature on <code>ams:sth:v1:{size}:{root}:{timestamp}</code>.
        </p>
    </section>
</main>
