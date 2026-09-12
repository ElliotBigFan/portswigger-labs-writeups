FROM php:8.2-apache

COPY XXE/shared /var/www/html/shared
COPY Business-Logic/labs/Lab-01-Email-Address-Parsing/app/ /var/www/html/

RUN mkdir -p /var/www/data \
    && chown -R www-data:www-data /var/www/html /var/www/data \
    && a2enmod rewrite \
    && echo 'ServerName localhost' > /etc/apache2/conf-available/servername.conf \
    && a2enconf servername
