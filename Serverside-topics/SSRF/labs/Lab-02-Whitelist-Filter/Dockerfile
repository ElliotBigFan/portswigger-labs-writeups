FROM php:8.2-apache

COPY XXE/shared /var/www/html/shared
COPY SSRF/labs/Lab-02-Whitelist-Filter/app/ /var/www/html/

RUN a2enmod rewrite \
    && sed -ri 's/AllowOverride None/AllowOverride All/g' /etc/apache2/apache2.conf \
    && chown -R www-data:www-data /var/www/html
