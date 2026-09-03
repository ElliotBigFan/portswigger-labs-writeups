FROM php:8.2-apache

COPY XXE/shared /var/www/html/shared
COPY XXE/labs/Lab-01-Basic-XXE/app/ /var/www/html/
COPY XXE/labs/Lab-01-Basic-XXE/secret/ /opt/lab-secret/

RUN chown -R www-data:www-data /var/www/html
