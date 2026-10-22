# Authentication labs

This topic contains local, white-box recreations of PortSwigger Web Security Academy authentication labs. The vulnerable source is intentionally exposed for training and should only be run in an isolated Docker environment.

## Labs

| Lab | Local URL | Main technique |
| --- | --- | --- |
| Broken brute-force protection, multiple credentials per request | http://localhost:3214 | Password-array type confusion and request-level rate limiting bypass |
| 2FA bypass using a brute-force attack | http://localhost:3215 | Resetting pre-authentication state after two failed MFA attempts |

## Lab 1: Broken brute-force protection, multiple credentials per request

Each lab is self-contained. To run Lab 1, open a terminal in its directory and run:

```powershell
docker compose up --build -d
```

Open [http://localhost:3214](http://localhost:3214). Stop this lab from the same directory:

```powershell
docker compose down
```

## Lab 2: 2FA bypass using a brute-force attack

Open a terminal in the Lab 2 directory and run:

```powershell
docker compose up --build -d
```

Open [http://localhost:3215](http://localhost:3215). Stop this lab from the same directory:

```powershell
docker compose down
```

## Notes about the recreation

- Lab 1 accepts the same JSON shape used by the original challenge and deliberately treats a password array as one rate-limit event.
- Lab 2 uses `carlos:montoya`. The local lab uses the deterministic MFA code `0427` for repeatable testing; the official hosted lab generates the code as part of the lab flow.
- Neither lab requires an Email client or Exploit server. Use Burp Repeater/Intruder, and a Burp Session Handling Macro for Lab 2.
- `/reset` and `/status` are local-test endpoints, not part of the user-facing lab workflow.

## Writeups

- [Lab 1 folder](Lab-01-Broken-Brute-Force-Multiple-Credentials/), including its standalone app, [English writeup](Lab-01-Broken-Brute-Force-Multiple-Credentials/WRITEUP.md), and [Vietnamese writeup](Lab-01-Broken-Brute-Force-Multiple-Credentials/WRITEUP_VN.md)
- [Lab 2 folder](Lab-02-2FA-Brute-Force/), including its standalone app, [English writeup](Lab-02-2FA-Brute-Force/WRITEUP.md), and [Vietnamese writeup](Lab-02-2FA-Brute-Force/WRITEUP_VN.md)

Each lab folder contains its own `app/`, `Dockerfile`, `docker-compose.yml`, `requirements.txt`, and run instructions. Start each lab from its own folder.
