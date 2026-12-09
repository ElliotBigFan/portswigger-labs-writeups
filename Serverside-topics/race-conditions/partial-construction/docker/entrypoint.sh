#!/bin/sh
set -eu

if [ "${SECURE_MODE:-0}" = "1" ]; then
    cp /var/www/secure/register.php /var/www/html/register.php
    cp /var/www/secure/confirm.php /var/www/html/confirm.php
fi

mkdir -p /var/www/data
php /var/www/html/init_db.php
chown -R www-data:www-data /var/www/data /var/www/html

sed "s/__PORT__/${PORT:-6930}/g" /etc/nginx/nginx.conf.template > /etc/nginx/nginx.conf

php-fpm -D
exec nginx -g 'daemon off;'
