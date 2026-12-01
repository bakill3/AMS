#!/bin/sh
set -e

cd /var/www/html

if [ "$1" = "apache2-foreground" ]; then
    mkdir -p storage
    php bin/ams key:generate
    php bin/ams migrate

    case "$(echo "${SEED_DEMO:-false}" | tr '[:upper:]' '[:lower:]')" in
        1|true|yes|on) php bin/ams seed ;;
    esac

    php bin/ams entropy:warm || echo "Entropy warm-up skipped."
    chown -R www-data:www-data storage
    chmod 600 storage/app.key 2>/dev/null || true
fi

exec docker-php-entrypoint "$@"
