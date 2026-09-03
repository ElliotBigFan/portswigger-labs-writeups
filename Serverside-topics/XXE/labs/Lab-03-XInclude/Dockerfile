FROM php:8.2-apache

COPY XXE/shared /var/www/html/shared
COPY XXE/labs/Lab-03-XInclude/app/ /var/www/html/
COPY XXE/labs/Lab-03-XInclude/secret/ /opt/lab-secret/

RUN chown -R www-data:www-data /var/www/html
