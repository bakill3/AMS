<?php
/**
 * @var string $content
 * @var string|null $title
 * @var string|null $csrf
 * @var string|null $bodyClass
 * @var list<string>|null $scripts  classic scripts (libsodium.js)
 * @var list<string>|null $modules  ES modules
 */
?><!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
    <meta name="color-scheme" content="dark">
    <meta name="theme-color" content="#070a12">
    <meta name="description" content="AMS - end-to-end encrypted messaging where every key is seeded by signed atmospheric noise.">
    <?php if (!empty($csrf)): ?><meta name="csrf-token" content="<?= e($csrf) ?>"><?php endif; ?>
    <meta name="core-wasm-integrity" content="<?= e(asset_integrity('core/ams_core_bg.wasm')) ?>">
    <?php if (!empty($streamUrl)): ?><meta name="stream-url" content="<?= e($streamUrl) ?>"><?php endif; ?>
    <title><?= e($title ?? 'AMS') ?></title>
    <link rel="icon" href="/assets/logo.svg" type="image/svg+xml">
    <link rel="stylesheet" href="<?= e(asset('app.css')) ?>" integrity="<?= e(asset_integrity('app.css')) ?>">
</head>
<body class="<?= e($bodyClass ?? '') ?>">
<?= $content ?>
<?php if (!empty($modules)): ?>
    <script type="importmap"><?= import_map() ?></script>
<?php endif; ?>
<?php foreach ($scripts ?? [] as $script): ?>
    <?php /* Integrity-Policy refuses scripts fetched in no-cors mode, which is what a classic script without crossorigin uses. */ ?>
    <script src="<?= e(asset($script)) ?>" integrity="<?= e(asset_integrity($script)) ?>" crossorigin="anonymous"></script>
<?php endforeach; ?>
<?php foreach ($modules ?? [] as $module): ?>
    <script type="module" src="<?= e(asset($module)) ?>" integrity="<?= e(asset_integrity($module)) ?>"></script>
<?php endforeach; ?>
</body>
</html>
