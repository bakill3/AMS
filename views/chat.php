<?php
/**
 * @var array<string, mixed> $me
 * @var string $csrf
 * @var string $host
 */
?>
<div class="app" id="app" data-me="<?= e(json_encode($me, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)) ?>" data-host="<?= e($host) ?>">
    <aside class="sidebar" aria-label="Conversations">
        <header class="sidebar-head">
            <a class="brand" href="/chat">
                <img src="/assets/logo.svg" alt="" width="30" height="30">
                <span>AMS</span>
            </a>
            <div class="head-actions">
                <button class="entropy-pill" id="entropy-pill" type="button" title="Entropy source">
                    <span class="dot"></span><span class="label">Noise</span>
                </button>
                <button class="icon-btn" id="communities-btn" type="button" title="Communities" aria-label="Communities">
                    <svg viewBox="0 0 24 24"><circle cx="12" cy="7" r="3"/><circle cx="5" cy="10" r="2"/><circle cx="19" cy="10" r="2"/><path d="M7 21v-2a5 5 0 0 1 10 0v2"/><path d="M2 20v-1a3 3 0 0 1 3-3"/><path d="M22 20v-1a3 3 0 0 0-3-3"/></svg>
                </button>
                <button class="icon-btn" id="new-group" type="button" title="New group" aria-label="New group">
                    <svg viewBox="0 0 24 24"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M19 8v6M22 11h-6"/></svg>
                </button>
            </div>
        </header>

        <div class="search">
            <svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>
            <input id="search" type="search" placeholder="Find people or start a chat" autocomplete="off" spellcheck="false" aria-label="Find people">
            <kbd>Ctrl K</kbd>
        </div>

        <div class="search-results" id="search-results" hidden></div>

        <div class="folder-tabs" id="folder-tabs" role="tablist" aria-label="Folders" hidden></div>

        <nav class="conversation-list" id="conversation-list" aria-label="Conversation list"></nav>

        <button class="trust-bar" id="trust-bar" type="button" title="Key transparency status">
            <span class="trust-dot"></span><span class="trust-text">Checking key transparency…</span>
        </button>

        <footer class="me-card">
            <button class="me-button" id="me-button" type="button" title="Settings, passkeys and safety number">
                <span class="me-avatar" id="me-avatar"></span>
                <span class="me-text">
                    <strong><?= e($me['display_name']) ?></strong>
                    <span>@<?= e($me['username']) ?></span>
                </span>
            </button>
            <span class="onion-badge" id="onion-badge" hidden title="Loaded through the Tor hidden service: the server does not see your network address">onion</span>
            <span class="conn" id="conn-status" title="Realtime connection"></span>
            <form method="post" action="/logout" id="logout-form">
                <input type="hidden" name="_csrf" value="<?= e($csrf) ?>">
                <button class="icon-btn" type="submit" title="Sign out" aria-label="Sign out">
                    <svg viewBox="0 0 24 24"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/></svg>
                </button>
            </form>
        </footer>
    </aside>

    <main class="chat" id="chat">
        <section class="empty" id="empty-state">
            <canvas class="noise-canvas" data-noise></canvas>
            <div class="grain"></div>
            <div class="empty-inner">
                <div class="orb"><img src="/assets/logo.svg" alt="" width="56" height="56"></div>
                <h1>Say something <span class="grad">unpredictable.</span></h1>
                <p>Pick a conversation, search for someone, or start a group. Every new conversation key is
                    mixed in your browser from signed atmospheric noise and your own randomness.</p>
                <div class="stats" id="entropy-stats"></div>
            </div>
        </section>

        <section class="thread" id="thread" hidden>
            <header class="thread-head">
                <button class="icon-btn back" id="back-btn" type="button" aria-label="Back to conversations">
                    <svg viewBox="0 0 24 24"><path d="M19 12H5"/><path d="m12 19-7-7 7-7"/></svg>
                </button>
                <div class="peer-avatar" id="peer-avatar"></div>
                <div class="peer-text">
                    <strong id="peer-name"></strong>
                    <span id="peer-status"></span>
                </div>
                <button class="icon-btn call-start" id="call-voice" type="button" title="Voice call (end-to-end encrypted)" aria-label="Start voice call" hidden>
                    <svg viewBox="0 0 24 24"><path d="M22 16.9v3a2 2 0 0 1-2.2 2 19.8 19.8 0 0 1-8.6-3.1 19.5 19.5 0 0 1-6-6A19.8 19.8 0 0 1 2.1 4.2 2 2 0 0 1 4.1 2h3a2 2 0 0 1 2 1.7c.1.9.4 1.8.7 2.7a2 2 0 0 1-.5 2.1L8 9.8a16 16 0 0 0 6 6l1.3-1.3a2 2 0 0 1 2.1-.4c.9.3 1.8.6 2.7.7a2 2 0 0 1 1.7 2z"/></svg>
                </button>
                <button class="icon-btn call-start" id="call-video" type="button" title="Video call (end-to-end encrypted)" aria-label="Start video call" hidden>
                    <svg viewBox="0 0 24 24"><path d="m16 13 5.2 3.5a.5.5 0 0 0 .8-.4V7.9a.5.5 0 0 0-.8-.4L16 11"/><rect x="2" y="6" width="14" height="12" rx="2"/></svg>
                </button>
                <button class="key-chip" id="key-chip" type="button" title="Conversation key details"></button>
                <button class="cipher-toggle" id="cipher-toggle" type="button" aria-pressed="false" title="Cipher view: what the server stores (Alt+C)">
                    <svg viewBox="0 0 24 24"><path d="m16 18 6-6-6-6"/><path d="m8 6-6 6 6 6"/></svg>
                    <span>Cipher view</span>
                </button>
            </header>

            <div class="cipher-banner" id="cipher-banner" hidden>
                <svg viewBox="0 0 24 24"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.7 4 3 9 3s9-1.3 9-3V5"/><path d="M3 12c0 1.7 4 3 9 3s9-1.3 9-3"/></svg>
                <span>This is everything the server holds: a nonce, padded XChaCha20-Poly1305 ciphertext and an Ed25519 signature. It has no key to read any of it.</span>
            </div>

            <div class="pin-bar" id="pin-bar" hidden></div>
            <div class="scheduled-bar" id="scheduled-bar" hidden></div>

            <div class="messages" id="messages" role="log" aria-live="polite"></div>

            <div class="attach-tray" id="attach-tray" hidden></div>

            <form class="composer" id="composer" autocomplete="off">
                <button class="icon-btn attach-btn" id="attach-btn" type="button" title="Attach an encrypted file (max 10 MB)" aria-label="Attach file">
                    <svg viewBox="0 0 24 24"><path d="m21.4 11.1-9.2 9.2a6 6 0 0 1-8.5-8.5l9.2-9.2a4 4 0 0 1 5.7 5.7l-9.2 9.2a2 2 0 0 1-2.8-2.8l8.5-8.5"/></svg>
                </button>
                <input type="file" id="file-input" hidden>
                <button class="icon-btn poll-btn" id="poll-btn" type="button" title="Create an encrypted poll" aria-label="Create poll">
                    <svg viewBox="0 0 24 24"><path d="M3 3v18h18"/><path d="M7 16v-3"/><path d="M12 16V8"/><path d="M17 16v-6"/></svg>
                </button>
                <button class="icon-btn doc-btn" id="doc-btn" type="button" title="Start a shared encrypted document" aria-label="New shared document">
                    <svg viewBox="0 0 24 24"><path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M14 3v6h6"/><path d="M8 13h8M8 17h5"/></svg>
                </button>
                <button class="icon-btn mic-btn" id="mic-btn" type="button" title="Record an encrypted voice message" aria-label="Record voice message" aria-pressed="false">
                    <svg viewBox="0 0 24 24"><rect x="9" y="2" width="6" height="12" rx="3"/><path d="M5 10a7 7 0 0 0 14 0"/><path d="M12 17v5"/></svg>
                </button>
                <button class="icon-btn timer-btn" id="timer-btn" type="button" title="Disappearing messages" aria-label="Disappearing messages">
                    <svg viewBox="0 0 24 24"><circle cx="12" cy="13" r="8"/><path d="M12 9v4l2.5 2.5"/><path d="M9 2h6"/></svg>
                </button>
                <div class="composer-box">
                    <textarea id="composer-input" rows="1" maxlength="4000" placeholder="Write an end-to-end encrypted message…" aria-label="Message"></textarea>
                    <span class="counter" id="counter" hidden></span>
                </div>
                <button class="send-btn" id="send-btn" type="submit" aria-label="Send" disabled>
                    <svg viewBox="0 0 24 24"><path d="M22 2 11 13"/><path d="M22 2 15 22l-4-9-9-4 20-7z"/></svg>
                </button>
            </form>
        </section>
    </main>

    <div class="scrim" id="scrim" hidden></div>
    <aside class="drawer" id="drawer" aria-hidden="true" aria-labelledby="drawer-title">
        <header>
            <h2 id="drawer-title"></h2>
            <button class="icon-btn" id="drawer-close" type="button" aria-label="Close">
                <svg viewBox="0 0 24 24"><path d="M18 6 6 18M6 6l12 12"/></svg>
            </button>
        </header>
        <div class="drawer-body" id="drawer-body"></div>
    </aside>

    <div class="modal-wrap" id="modal" hidden>
        <div class="modal" role="dialog" aria-modal="true" aria-labelledby="modal-title">
            <header>
                <h2 id="modal-title"></h2>
                <button class="icon-btn" id="modal-close" type="button" aria-label="Close">
                    <svg viewBox="0 0 24 24"><path d="M18 6 6 18M6 6l12 12"/></svg>
                </button>
            </header>
            <div class="modal-body" id="modal-body"></div>
        </div>
    </div>

    <div class="unlock" id="unlock" hidden>
        <canvas class="noise-canvas" data-noise></canvas>
        <form class="unlock-card" id="unlock-form">
            <div class="orb small"><img src="/assets/logo.svg" alt="" width="40" height="40"></div>
            <h2>Unlock your keys</h2>
            <p class="muted">You're signed in, but this tab doesn't have your private keys yet. Your password decrypts them locally. It is never sent anywhere.</p>
            <label class="field">
                <span>Password</span>
                <input type="password" name="password" autocomplete="current-password" required>
            </label>
            <div class="alert" id="unlock-error" hidden><span></span></div>
            <button class="btn btn-primary btn-block" type="submit">Unlock</button>
            <button class="btn btn-ghost btn-block" type="button" id="unlock-passkey" hidden>Unlock with a passkey</button>
        </form>
    </div>
</div>
<div class="toasts" id="toasts" aria-live="assertive"></div>
