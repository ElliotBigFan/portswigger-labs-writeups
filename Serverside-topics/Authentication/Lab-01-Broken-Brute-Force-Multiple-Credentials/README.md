# Lab 1 — Broken brute-force protection, multiple credentials per request

This folder is a standalone local version of the authentication lab. It includes the vulnerable source at app/auth_labs.py, its own Docker configuration, and both language versions of the writeup.

## Run

From this folder:

```powershell
docker compose up --build -d
```

Open http://localhost:3214. Stop the lab from this folder:

```powershell
docker compose down
```

Lab 1 uses carlos:michael. Lab 2 uses carlos:montoya and a deterministic local MFA code of 0427.
