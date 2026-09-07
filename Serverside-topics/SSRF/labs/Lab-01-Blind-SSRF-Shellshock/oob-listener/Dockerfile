FROM php:8.2-apache

COPY SSRF/labs/Lab-01-Blind-SSRF-Shellshock/oob-listener/app/ /var/www/html/

RUN mkdir -p /var/lib/oob \
    && printf '[]' > /var/lib/oob/interactions.json \
    && chown -R www-data:www-data /var/www/html /var/lib/oob
