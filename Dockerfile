# syntax=docker/dockerfile:1

# ---- Composer dependencies --------------------------------------------------
FROM composer:2 AS vendor
WORKDIR /app
COPY composer.json composer.lock ./
RUN composer install --no-dev --no-interaction --no-progress --prefer-dist \
        --no-scripts --no-autoloader --ignore-platform-req=ext-*
COPY src ./src
RUN composer dump-autoload --no-dev --optimize --classmap-authoritative

FROM vendor AS vendor-dev
RUN composer install --no-interaction --no-progress --prefer-dist --ignore-platform-req=ext-* \
    && composer dump-autoload --optimize

# ---- On-device AI runtime and models ----------------------------------------
# Pinned by hash in ai/manifest.json and served from this origin, so browsers never fetch
# them from a CDN or model hub. Build with --build-arg AI_MODELS=0 to leave them out.
FROM php:8.3-cli AS ai
ARG AI_MODELS=1
WORKDIR /app
COPY --from=vendor /app/vendor ./vendor
COPY src ./src
COPY bin ./bin
COPY ai ./ai
RUN mkdir -p public/ai && if [ "$AI_MODELS" = "1" ]; then php bin/ams ai:fetch; fi

# ---- Runtime image ----------------------------------------------------------
FROM php:8.3-apache AS app

RUN set -eux; \
    pecl install redis; \
    docker-php-ext-enable redis; \
    docker-php-ext-install -j"$(nproc)" pdo_mysql opcache; \
    rm -rf /tmp/pear; \
    a2enmod headers expires; \
    echo 'ServerName localhost' > /etc/apache2/conf-available/servername.conf; \
    echo 'ServerTokens Prod' >> /etc/apache2/conf-available/servername.conf; \
    echo 'ServerSignature Off' >> /etc/apache2/conf-available/servername.conf; \
    a2enconf servername

COPY docker/apache.conf /etc/apache2/sites-available/000-default.conf
COPY docker/php.ini "$PHP_INI_DIR/conf.d/zz-ams.ini"
COPY docker/entrypoint.sh /usr/local/bin/ams-entrypoint

WORKDIR /var/www/html
COPY --from=vendor /app/vendor ./vendor
COPY . .
COPY --from=ai /app/public/ai ./public/ai
RUN chmod +x /usr/local/bin/ams-entrypoint bin/ams \
    && mkdir -p storage \
    && chown -R www-data:www-data storage

VOLUME ["/var/www/html/storage"]
EXPOSE 80
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=5 \
    CMD curl -fsS http://localhost/health || exit 1

ENTRYPOINT ["ams-entrypoint"]
CMD ["apache2-foreground"]

# ---- Test image: same runtime + dev dependencies ---------------------------
FROM app AS test
COPY --from=vendor-dev /app/vendor ./vendor
ENTRYPOINT []
CMD ["vendor/bin/phpunit"]
