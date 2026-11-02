FROM httpd:2.4.52
# Replace the default config with our lab config and add the app.
COPY conf/httpd.conf /usr/local/apache2/conf/httpd.conf
COPY htdocs/ /usr/local/apache2/htdocs/
# Debian 11 (bullseye) repos are EOL -> archive.debian.org. Point sources there
# so python3 (needed for the CGI app) can be installed.
RUN sed -i 's|deb.debian.org/debian|archive.debian.org/debian|g; s|security.debian.org/debian-security|archive.debian.org/debian-security|g; /bullseye-updates/d' /etc/apt/sources.list \
 && apt-get update -qq -o Acquire::Check-Valid-Until=false \
 && apt-get install -y -qq -o Acquire::Check-Valid-Until=false python3 \
 && chmod +x /usr/local/apache2/htdocs/cgi-bin/app.py \
 && sed -i '1s|^#!/usr/bin/env python3|#!/usr/bin/python3|' /usr/local/apache2/htdocs/cgi-bin/app.py \
 && rm -f /usr/local/apache2/htdocs/index.html
EXPOSE 80
