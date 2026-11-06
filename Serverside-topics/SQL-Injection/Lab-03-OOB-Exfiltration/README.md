# Blind SQL injection with out-of-band data exfiltration

This directory contains a standalone local implementation of this lab.

## Run

From this directory, run:

```powershell
docker compose up --build -d
```

Open [http://localhost:8503](http://localhost:8503). Stop it with:

```powershell
docker compose down
```

The application source is in [app/app.py](app/app.py). The English and Vietnamese walkthroughs are [WRITEUP.md](WRITEUP.md) and [WRITEUP_VN.md](WRITEUP_VN.md).

