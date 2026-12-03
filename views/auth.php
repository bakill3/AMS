<?php
/**
 * @var string $mode  "login" | "register"
 * @var bool $demo
 * @var string $csrf
 */
$isLogin = $mode === 'login';
$isRecover = $mode === 'recover';
?>
<main class="auth">
    <section class="auth-hero">
        <canvas class="noise-canvas" data-noise></canvas>
        <div class="grain"></div>
        <div class="auth-hero-inner">
            <a class="brand brand-lg" href="/">
                <img src="/assets/logo.svg" alt="" width="40" height="40">
                <span>AMS</span>
            </a>

            <h1>Messages sealed with keys <span class="grad">pulled from the sky.</span></h1>
            <p class="lead">
                End-to-end encrypted chat. Your browser mixes <strong>signed atmospheric noise</strong> from
                random.org with its own randomness into every conversation key, then encrypts and signs each
                message before it leaves your device. The server only ever relays ciphertext.
            </p>

            <ul class="pillars">
                <li>
                    <span class="pillar-icon"><svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg></span>
                    <div><strong>Zero-knowledge, end to end</strong><span>Your password never leaves the browser. Neither do your keys.</span></div>
                </li>
                <li>
                    <span class="pillar-icon"><svg viewBox="0 0 24 24"><path d="M6 16.3A5 5 0 0 1 7 6.4a6 6 0 0 1 11.3 2A4.5 4.5 0 0 1 18 17.3"/><path d="m13 12-3 5h4l-3 5"/></svg></span>
                    <div><strong>Auditable randomness</strong><span>Every key's entropy carries a random.org signature you can verify.</span></div>
                </li>
                <li>
                    <span class="pillar-icon"><svg viewBox="0 0 24 24"><circle cx="12" cy="5" r="2"/><circle cx="6" cy="19" r="2"/><circle cx="18" cy="19" r="2"/><path d="M12 7v4M12 11l-6 6M12 11l6 6"/></svg></span>
                    <div><strong>Key transparency</strong><span>Public keys live in an append-only Merkle log the server can't rewrite.</span></div>
                </li>
            </ul>
        </div>
    </section>

    <section class="auth-panel">
        <form class="auth-card" id="auth-form" data-mode="<?= e($mode) ?>" novalidate>
            <a class="brand brand-mobile" href="/">
                <img src="/assets/logo.svg" alt="" width="32" height="32">
                <span>AMS</span>
            </a>

            <h2><?= $isLogin ? 'Welcome back' : ($isRecover ? 'Recover your account' : 'Create your account') ?></h2>
            <p class="muted"><?= $isLogin ? 'Your password unlocks your keys - in this browser only.' : ($isRecover ? 'Your recovery code unwraps your keys here, in the browser. Then you choose a new password.' : 'Your keys are generated right here. Nobody else ever holds them.') ?></p>

            <div class="alert" role="alert" id="auth-error" hidden>
                <svg viewBox="0 0 24 24"><path d="M12 9v4M12 17h.01"/><path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/></svg>
                <span></span>
            </div>

            <label class="field">
                <span>Username</span>
                <input name="username" autocomplete="username webauthn" autocapitalize="none" spellcheck="false" required
                       minlength="3" maxlength="24" pattern="[A-Za-z0-9_]{3,24}" autofocus>
            </label>

            <?php if ($mode === 'register'): ?>
                <label class="field">
                    <span>Display name <em>optional</em></span>
                    <input name="display_name" autocomplete="name" maxlength="48">
                </label>
            <?php endif; ?>

            <?php if ($isRecover): ?>
                <label class="field">
                    <span>Recovery code</span>
                    <input name="recovery_code" autocomplete="off" autocapitalize="characters" spellcheck="false" required
                           placeholder="XXXX-XXXX-XXXX-…" class="mono">
                    <small class="hint">The 64-character code AMS showed you when you set up recovery.</small>
                </label>
            <?php endif; ?>

            <label class="field">
                <span><?= $isRecover ? 'New password' : 'Password' ?></span>
                <input type="password" name="password" required minlength="<?= $isLogin ? 1 : 10 ?>"
                       autocomplete="<?= $isLogin ? 'current-password' : 'new-password' ?>">
                <?php if ($mode === 'register'): ?><small class="hint">At least 10 characters. Without a recovery code there is no reset: it is the only key to your messages.</small><?php endif; ?>
                <?php if ($isRecover): ?><small class="hint">At least 10 characters. Your keys, devices and passkeys stay as they are.</small><?php endif; ?>
            </label>

            <button class="btn btn-primary btn-block" type="submit" id="auth-submit">
                <span><?= $isLogin ? 'Unlock & sign in' : ($isRecover ? 'Unwrap keys & set password' : 'Generate keys & create account') ?></span>
                <svg viewBox="0 0 24 24"><path d="M5 12h14"/><path d="m12 5 7 7-7 7"/></svg>
            </button>

            <div class="progress" id="auth-progress" hidden>
                <div class="progress-bar"><i></i></div>
                <span id="auth-progress-text">Deriving keys with Argon2id…</span>
            </div>

            <?php if ($isLogin): ?>
                <div class="divider"><span>or</span></div>
                <button class="btn btn-ghost btn-block" type="button" id="passkey-login">
                    <svg viewBox="0 0 24 24"><circle cx="9" cy="8" r="4"/><path d="M3 21v-1a6 6 0 0 1 9.5-4.9"/><circle cx="17.5" cy="15.5" r="2.5"/><path d="M17.5 18v4M17.5 20.5h2"/></svg>
                    <span>Sign in with a passkey</span>
                </button>
            <?php endif; ?>

            <p class="switch">
                <?php if ($isLogin): ?>
                    New here? <a href="/register">Create an account</a> · <a href="/recover">Lost your password?</a>
                <?php elseif ($isRecover): ?>
                    Remembered it? <a href="/login">Sign in</a>
                <?php else: ?>
                    Already have an account? <a href="/login">Sign in</a>
                <?php endif; ?>
            </p>

            <?php if ($demo && $isLogin): ?>
                <div class="demo-hint">
                    <span class="demo-label">Demo</span>
                    Sign in as <button type="button" class="link" data-demo="alice">alice</button>,
                    <button type="button" class="link" data-demo="bob">bob</button>,
                    <button type="button" class="link" data-demo="carol">carol</button> or
                    <button type="button" class="link" data-demo="dave">dave</button>
                    with password <code>atmospheric</code>. Open two browsers to chat with yourself.
                </div>
            <?php endif; ?>

            <p class="audit-links">
                <a href="/ledger">Entropy ledger</a> · <a href="/transparency">Key transparency log</a>
            </p>
        </form>
    </section>
</main>
