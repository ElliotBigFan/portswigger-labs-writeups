# Authentication labs

This topic contains local, white-box recreations of PortSwigger Web Security Academy authentication labs. The vulnerable source is intentionally exposed for training and should only be run in an isolated Docker environment.

## Labs

| Lab | Local URL | Main technique |
| --- | --- | --- |
| Broken brute-force protection, multiple credentials per request | http://localhost:3214 | Password-array type confusion and request-level rate limiting bypass |

## Lab 1: Broken brute-force protection, multiple credentials per request

Each lab is self-contained. To run Lab 1, open a terminal in its directory and run:

```powershell
docker compose up --build -d
```

Open [http://localhost:3214](http://localhost:3214). Stop this lab from the same directory:

```powershell
docker compose down
```

## Notes about the recreation

- Lab 1 accepts the same JSON shape used by the original challenge and deliberately treats a password array as one rate-limit event.
- This lab does not require an Email client or Exploit server. Use Burp Repeater to inspect the JSON login request.
- `/reset` and `/status` are local-test endpoints, not part of the user-facing lab workflow.

## Writeups

- [Lab 1 folder](Lab-01-Broken-Brute-Force-Multiple-Credentials/), including its standalone app, [English writeup](Lab-01-Broken-Brute-Force-Multiple-Credentials/WRITEUP.md), and [Vietnamese writeup](Lab-01-Broken-Brute-Force-Multiple-Credentials/WRITEUP_VN.md)

The lab folder contains its own `app/`, `Dockerfile`, `docker-compose.yml`, `requirements.txt`, and run instructions. Start it from its own folder.
