# GraphQL API vulnerabilities labs

This topic contains three self-contained Docker labs based on PortSwigger Web Security Academy:

- `http://localhost:8401` — Finding a hidden GraphQL endpoint
- `http://localhost:8402` — Bypassing GraphQL brute force protections
- `http://localhost:8403` — Performing CSRF exploits over GraphQL
- `http://localhost:8404` — Local Exploit Server for Lab 3

## Run

Open a terminal in the directory containing this `docker-compose.yml` and run:

```powershell
docker compose up --build -d
```

Stop the topic with:

```powershell
docker compose down
```

The labs are intentionally vulnerable and should only be exposed to a local training environment. Recreating the containers resets their local data and solved state.

## PortSwigger support-service mapping

The CSRF lab uses a local Exploit Server service on port `8404`. It stores the submitted HTML and provides a **Deliver exploit to victim** action. Delivery is simulated inside the Docker network with a dedicated victim session, so no external PortSwigger service is required. The other two labs do not use an Email client or Exploit Server in the original workflow.
