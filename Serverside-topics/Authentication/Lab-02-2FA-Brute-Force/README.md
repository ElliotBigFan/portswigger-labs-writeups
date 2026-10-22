# Lab 2 — 2FA bypass using a brute-force attack

This folder is a standalone local version of the authentication lab. It includes the vulnerable source at app/auth_labs.py, its own Docker configuration, and both language versions of the writeup.

## Run

From this folder:

```powershell
docker compose up --build -d
```

Open http://localhost:3215/login. Stop the lab from this folder:

```powershell
docker compose down
```

Lab 1 uses carlos:michael. Lab 2 uses carlos:montoya and a deterministic local MFA code of 0427.

Optional automation helper (run from this folder after starting the container):

```powershell
python -m pip install -r tests/requirements.txt
python tests/bruteforce.py
```

The helper makes requests only to the local lab URL by default. To target another local port, pass the base URL as its first argument.
