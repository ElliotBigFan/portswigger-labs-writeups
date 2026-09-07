FROM php:8.2-apache

COPY XXE/shared /var/www/html/shared
COPY SSRF/labs/Lab-01-Blind-SSRF-Shellshock/app/ /var/www/html/

RUN chown -R www-data:www-data /var/www/html
