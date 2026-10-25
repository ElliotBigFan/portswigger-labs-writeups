# JWT authentication labs

JWT is organized under Advanced-topics. Each lab folder contains its own app source, Docker configuration, helper scripts where needed, and English/Vietnamese writeups.

| Lab | Folder | URL | Technique |
|---|---|---|---|
| JWT authentication bypass via algorithm confusion | [Lab-01-Algorithm-Confusion](Lab-01-Algorithm-Confusion/) | http://localhost:8701 | Reuse an exposed RSA public key as an HMAC secret |
| JWT authentication bypass via algorithm confusion with no exposed key | [Lab-02-Algorithm-Confusion-No-Exposed-Key](Lab-02-Algorithm-Confusion-No-Exposed-Key/) | http://localhost:8702 | Recover the RSA modulus from signatures |

Training credentials: wiener:peter.

Run one lab from its own folder:

~~~powershell
docker compose up --build -d
docker compose down
~~~

The topic-level Compose file can start both labs together. Do not run it alongside one of the per-lab Compose files because they use the same host ports.
