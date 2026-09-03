FROM php:8.2-apache

COPY XXE/shared /var/www/html/shared
COPY XXE/labs/Lab-02-XXE-SSRF/app/ /var/www/html/

RUN chown -R www-data:www-data /var/www/html
