# Server-side request forgery (SSRF)

This topic contains two local Docker labs based on PortSwigger Web Security Academy:

- Lab-01-Blind-SSRF-Shellshock: blind SSRF through the Referer header followed by a Shellshock-style User-Agent payload.
- Lab-02-Whitelist-Filter: a whitelist validation bypass caused by inconsistent URL parsing and double URL decoding.

Start from this directory:

~~~powershell
docker compose up --build -d
~~~

Open:

- Lab 1: http://localhost:8101
- Lab 1 OOB interaction viewer: http://localhost:8181/interactions.php
- Lab 2: http://localhost:8102

The internal services are reachable only from their corresponding Docker network.

Stop the topic:

~~~powershell
docker compose down
~~~
