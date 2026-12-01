<?php
/**
 * @var int $status
 * @var string $message
 */
?>
<main class="error-page">
    <div class="error-card">
        <img src="/assets/logo.svg" alt="" width="44" height="44">
        <p class="error-code"><?= e($status) ?></p>
        <h1><?= e($message) ?></h1>
        <a class="btn btn-primary" href="/">Take me home</a>
    </div>
</main>
