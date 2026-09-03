FROM php:8.2-apache

COPY XXE/shared /var/www/html/shared
COPY XXE/labs/Lab-04-Local-DTD/app/ /var/www/html/
COPY XXE/labs/Lab-04-Local-DTD/dtd/docbookx.dtd /usr/share/yelp/dtd/docbookx.dtd

RUN chown -R www-data:www-data /var/www/html
