<?php

declare(strict_types=1);

namespace Deost\Ams\Http;

final class View
{
    /**
     * Render views/{$template}.php inside views/layout.php.
     *
     * @param array<string, mixed> $data
     */
    public static function page(string $template, array $data = [], int $status = 200): Response
    {
        $data['content'] = self::render($template, $data);

        return Response::html(self::render('layout', $data), $status);
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function render(string $template, array $data = []): string
    {
        $file = dirname(__DIR__, 2) . '/views/' . $template . '.php';

        return (static function (string $__file, array $__data): string {
            extract($__data, EXTR_SKIP);
            ob_start();
            try {
                require $__file;
            } catch (\Throwable $e) {
                ob_end_clean();
                throw $e;
            }

            return (string) ob_get_clean();
        })($file, $data);
    }
}
