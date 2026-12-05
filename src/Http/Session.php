<?php

declare(strict_types=1);

namespace Deost\Ams\Http;

use Deost\Ams\Support\Env;

/**
 * Hardened PHP sessions, stored in Redis when available so any number of web
 * containers can serve the same user.
 */
final class Session
{
    public static function start(Request $request): void
    {
        // The command line has no cookies to carry a session: tests drive the kernel
        // in-process with $_SESSION filled in directly.
        if (session_status() === PHP_SESSION_ACTIVE || PHP_SAPI === 'cli') {
            return;
        }

        $redisHost = Env::get('REDIS_HOST');
        if ($redisHost !== null && extension_loaded('redis')) {
            $query = ['prefix' => 'ams:sess:'];
            if (($password = Env::get('REDIS_PASSWORD')) !== null) {
                $query['auth'] = $password;
            }
            ini_set('session.save_handler', 'redis');
            ini_set('session.save_path', sprintf('tcp://%s:%d?%s', $redisHost, Env::int('REDIS_PORT', 6379), http_build_query($query)));
        }

        // Plain serialize() format, so the async realtime server can read sessions from Redis.
        ini_set('session.serialize_handler', 'php_serialize');
        ini_set('session.use_strict_mode', '1');
        ini_set('session.use_only_cookies', '1');
        ini_set('session.gc_maxlifetime', (string) (60 * 60 * 24 * 7));

        session_name('ams_session');
        session_set_cookie_params([
            'lifetime' => 60 * 60 * 24 * 7,
            'path' => '/',
            'secure' => $request->isSecure(),
            'httponly' => true,
            'samesite' => 'Lax',
        ]);

        session_start();
    }

    /**
     * Drop a session this request just created, and the cookie that would announce it.
     *
     * For requests about to be refused for having no session. A late request from a
     * page that just signed out carries the old, destroyed id; strict mode answers it
     * with a fresh session and a Set-Cookie, which can replace the cookie the sign-in
     * page was given a moment earlier, after which the sign-in form's CSRF token no
     * longer matches.
     */
    public static function discardIfNew(Request $request): void
    {
        if (session_status() !== PHP_SESSION_ACTIVE || $request->cookie((string) session_name()) === session_id()) {
            return;
        }
        session_abort();
        header_remove('Set-Cookie');
    }

    /** A fresh session id for the same data, so a copied cookie stops working. */
    public static function regenerate(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_regenerate_id(true);
        }
    }

    /** Release the session lock early (long-lived requests such as the event stream). */
    public static function close(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }
    }
}
