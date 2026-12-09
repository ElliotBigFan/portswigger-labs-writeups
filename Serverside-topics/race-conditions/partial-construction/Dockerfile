FROM php:8.2-fpm-alpine

RUN apk add --no-cache nginx openssl && \
    mkdir -p /var/www/data /var/www/secure /etc/nginx/ssl /run/nginx

COPY app/ /var/www/html/
COPY secure/ /var/www/secure/
COPY docker/nginx.conf.template /etc/nginx/nginx.conf.template
COPY docker/php-fpm.conf /usr/local/etc/php-fpm.d/zz-lab.conf
COPY docker/php.ini /usr/local/etc/php/conf.d/zz-lab.ini
COPY docker/entrypoint.sh /entrypoint.sh

RUN sed -i 's/\r$//' /entrypoint.sh /etc/nginx/nginx.conf.template && \
    chmod +x /entrypoint.sh && \
    printf "[req]\ndistinguished_name=dn\nx509_extensions=v3_req\nprompt=no\n[dn]\nCN=localhost\n[v3_req]\nsubjectAltName=DNS:localhost,DNS:lab,DNS:lab-secure,IP:127.0.0.1\n" > /tmp/cert.cnf && \
    openssl req -x509 -newkey rsa:2048 -nodes -keyout /etc/nginx/ssl/key.pem -out /etc/nginx/ssl/cert.pem -days 365 -config /tmp/cert.cnf && \
    rm -f /tmp/cert.cnf

EXPOSE 6930 6931

ENTRYPOINT ["/entrypoint.sh"]
