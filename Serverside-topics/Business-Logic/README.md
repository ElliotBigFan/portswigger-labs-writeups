# Business logic labs

This topic contains two local, white-box training labs based on PortSwigger Web Security Academy business logic examples:

- `http://localhost:8301` — **Bypassing access controls using email address parsing discrepancies**
- `http://localhost:8302` — **Authentication bypass via encryption oracle**

## Run the labs

Open a terminal in the directory containing this `docker-compose.yml` file and run:

```powershell
docker compose up --build -d
```

Stop and remove the containers with:

```powershell
docker compose down
```

The labs are intentionally vulnerable and should only be exposed on a local training machine. Recreating the containers resets their local data and solved state.

## PortSwigger feature mapping

The first Academy lab uses an exploit-server email client to receive the confirmation link. The local version provides `/mailbox.php`, a deliberately small local Email client that displays only messages delivered to the simulated `local-exploit` mailbox, together with the parsed delivery address. A normal `@ginandjuice.shop` message is not exposed in this mailbox. This keeps the exercise self-contained while preserving the parser discrepancy.

The encryption-oracle lab does not require an email client or an exploit server. Its two oracles are the comment endpoint that encrypts attacker-controlled input and the blog endpoint that decrypts the `notification` cookie.

Each lab also has a `secure-reference/` directory. These files are reference snippets and are not copied into the vulnerable webroot.
